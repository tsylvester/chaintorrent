//! Unit tests for `concrete-resolution-stage::hedged_resolver` covering all ten `DefaultHedged` `PR-03`/`PR-06`/`PR-07`/`PR-08` branches.

use std::sync::atomic::Ordering;

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage,
    ResolutionStageFinalityMode, ResolutionStageOperationKind, ResolutionStageOutputForm,
    ResolvePackageInputOverrides, build_resolve_package_input,
};

use crate::declaration::{PlanParametersFromSettingsParams, build_plan_parameters_from_settings};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::{Settings, SettingsConstructorParamsOverrides, build_settings};

use super::test_harness::{
    CasStubBehavior, ClockStubBehavior, HashingStubBehavior, IngestStubBehavior,
    StorageStubBehavior, deployment_id_with_byte, make_cas_deps, make_clock_deps,
    make_hashing_deps, make_ingest_deps, make_storage_deps, root_with_byte, run_future,
};
use super::test_harness_remote::{
    ConsumptionStubBehavior, CustodyStubBehavior, DiscoveryStubBehavior, TransportStubBehavior,
    make_consumption_deps, make_custody_deps, make_discovery_deps, make_quorum_view_deps,
    make_transport_deps,
};
use super::{
    CacheOnlyResolverDepsOverrides, HedgedResolverDepsOverrides, HedgedResolverRemoteDepsOverrides,
    RemoteResolutionCallConfigOverrides, ResolvePackageParamsOverrides, ResolvePackagePayload,
    ResolvePackagePayloadOverrides, ResolvePackageReturn, build_cache_only_resolver_deps,
    build_hedged_resolver_deps, build_hedged_resolver_remote_deps,
    build_remote_resolution_call_config, build_resolve_package_params,
    build_resolve_package_payload, resolve_package,
};

pub(super) fn hedged_settings(consent_grants: bool, consent_prefetch: bool) -> Settings {
    build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
        automatic_grant_requests_consented: Some(consent_grants),
        ciphertext_prefetch_consented: Some(consent_prefetch),
        first_run_doubling_disclosed: Some(true),
        ..SettingsConstructorParamsOverrides::default()
    })
}

fn hedged_payload(root: CtMerkle512Root, ingest_available: bool) -> ResolvePackagePayload {
    build_resolve_package_payload(ResolvePackagePayloadOverrides {
        input: Some(build_resolve_package_input(ResolvePackageInputOverrides {
            expected_asset_root: Some(Some(root)),
            hash_card: Some(None),
            release_set: Some(None),
            ingest_available: Some(ingest_available),
            ..ResolvePackageInputOverrides::default()
        })),
        ..ResolvePackagePayloadOverrides::default()
    })
}

#[derive(Clone)]
pub(super) struct HedgedRunSpec {
    pub(super) cas: CasStubBehavior,
    pub(super) ingest: IngestStubBehavior,
    pub(super) hashing: HashingStubBehavior,
    pub(super) storage: StorageStubBehavior,
    pub(super) clock: ClockStubBehavior,
    pub(super) discovery: DiscoveryStubBehavior,
    pub(super) transport: TransportStubBehavior,
    pub(super) custody: CustodyStubBehavior,
    pub(super) consumption: ConsumptionStubBehavior,
    pub(super) quorum_healthy: bool,
    pub(super) ingest_available: bool,
    pub(super) consent_grants: bool,
    pub(super) consent_prefetch: bool,
}

pub(super) fn run_hedged(
    root: CtMerkle512Root,
    spec: HedgedRunSpec,
) -> Result<(ResolvePackageReturn, usize), String> {
    let settings = hedged_settings(spec.consent_grants, spec.consent_prefetch);
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("plan build failed: {err}"))?;
    let (cas_deps, _) = make_cas_deps(spec.cas);
    let (ingest_deps, _) = make_ingest_deps(spec.ingest);
    let hashing_deps = make_hashing_deps(spec.hashing);
    let (storage_deps, storage_calls) = make_storage_deps(spec.storage);
    let clock_deps = make_clock_deps(spec.clock);
    let local_deps = build_cache_only_resolver_deps(
        &cas_deps,
        &ingest_deps,
        &hashing_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyResolverDepsOverrides::default(),
    );
    let consumption_deps = make_consumption_deps(spec.consumption);
    let quorum_deps = make_quorum_view_deps(spec.quorum_healthy)?;
    let transport_deps = make_transport_deps(spec.transport);
    let discovery_deps = make_discovery_deps(spec.discovery);
    let custody_deps = make_custody_deps(spec.custody);
    let remote_deps = build_hedged_resolver_remote_deps(
        &consumption_deps,
        &quorum_deps,
        &transport_deps,
        &discovery_deps,
        &custody_deps,
        HedgedResolverRemoteDepsOverrides::default(),
    );
    let deps = build_hedged_resolver_deps(
        local_deps,
        HedgedResolverDepsOverrides {
            remote_deps: Some(Some(remote_deps)),
        },
    );
    let params = build_resolve_package_params(
        &settings,
        &plan,
        ResolvePackageParamsOverrides {
            remote_config: Some(Some(build_remote_resolution_call_config(
                RemoteResolutionCallConfigOverrides::default(),
            ))),
            ..ResolvePackageParamsOverrides::default()
        },
    );
    let payload = hedged_payload(root, spec.ingest_available);
    let outcome = run_future(resolve_package(&deps, params, payload))?;
    Ok((outcome, storage_calls.load(Ordering::SeqCst)))
}

/// Covers: PR-03, PR-06, BRANCH-RESOLVE-HEDGED-PLAINTEXT-CAS-HIT
/// Contract: DefaultHedged serves verified local plaintext CAS hits immediately with zero remote authorization or background queueing.
/// Arrange: DefaultHedged stubs where CAS ServeHit succeeds with matching root.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: resolves Ok with ResolvedPackageHedged, LocalPlaintextCas, PlaintextCasHit, and decryption_authorized == false.
#[test]
fn hedged_plaintext_cas_hit_serves_immediately_without_authorization() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x41_u8);
    let dep_id = deployment_id_with_byte(0x10_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::ServeValidHit(root),
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::OkTransaction,
        clock: ClockStubBehavior::ImmediateReady,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::PiecesReady,
        custody: CustodyStubBehavior::CredentialHeld,
        consumption: ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id: dep_id,
        },
        quorum_healthy: true,
        ingest_available: true,
        consent_grants: true,
        consent_prefetch: true,
    };

    // Act
    let (outcome, _) = run_hedged(root, spec)?;

    // Assert
    let output = outcome.map_err(|err| format!("expected Ok, got Err({err})"))?;
    assert!(matches!(
        output.output_form(),
        ResolutionStageOutputForm::ResolvedPackageHedged { .. }
    ));
    assert_eq!(
        output.chosen_stage(),
        ResolutionSourceStage::LocalPlaintextCas
    );
    assert_eq!(output.path_reason(), ResolutionPathReason::PlaintextCasHit);
    assert!(output.served_without_blocking_background());
    assert!(!output.decryption_authorized());
    assert_eq!(output.marked_deployment_dead(), None);
    assert!(!output.background_grant_request_queued());
    assert!(!output.background_prefetch_queued());
    Ok(())
} // hedged_plaintext_cas_hit_serves_immediately_without_authorization

/// Covers: PR-06, BRANCH-RESOLVE-HEDGED-CAS-ISOLATION-OR-INTEGRITY-REFUSED
/// Contract: DefaultHedged fails closed on plaintext CAS isolation violation or receipt/root mismatch.
/// Arrange: DefaultHedged stubs configured with ServeIsolationViolation and ServeInvalidReceipt.
/// Act: invoke resolve_package for both CAS refusal conditions.
/// Assert: returns PlaintextCasIsolationViolation and PlaintextIntegrityMismatch respectively.
#[test]
fn hedged_cas_isolation_and_integrity_refusals_fail_closed() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x42_u8);
    let dep_id = deployment_id_with_byte(0x11_u8);
    let base = HedgedRunSpec {
        cas: CasStubBehavior::ServeIsolationViolation,
        ingest: IngestStubBehavior::ServeTarball(root),
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::OkTransaction,
        clock: ClockStubBehavior::ImmediateReady,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::PiecesReady,
        custody: CustodyStubBehavior::CredentialHeld,
        consumption: ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id: dep_id,
        },
        quorum_healthy: true,
        ingest_available: true,
        consent_grants: false,
        consent_prefetch: false,
    };
    let mut bad_receipt = base.clone();
    bad_receipt.cas = CasStubBehavior::ServeInvalidReceipt(root);

    // Act
    let (iso_outcome, _) = run_hedged(root, base)?;
    let (rcpt_outcome, _) = run_hedged(root, bad_receipt)?;

    // Assert
    assert_eq!(
        iso_outcome,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextCasIsolationViolation { asset_root: root },
        )))
    );
    assert_eq!(
        rcpt_outcome,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: root,
                source_stage: ResolutionSourceStage::LocalPlaintextCas,
            },
        )))
    );
    Ok(())
} // hedged_cas_isolation_and_integrity_refusals_fail_closed

/// Covers: PR-03, PR-07, BRANCH-RESOLVE-HEDGED-LOCAL-CIPHERTEXT-AUTHORIZED
/// Contract: When LocalPlaintextCas misses or lags, LocalCiphertextHeldCredential decrypts via consumption-stage-port and commits to CAS.
/// Arrange: CAS ServeHit pending/miss, local storage ciphertext present, custody held, consumption authorizes and decrypts matching root.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: resolves Ok with LocalCiphertextHeldCredential, LocalCiphertextAuthorized, and decryption_authorized == true.
#[test]
fn hedged_local_ciphertext_authorized_serves_verified_plaintext() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x43_u8);
    let dep_id = deployment_id_with_byte(0x12_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::MissThenCommitOk(root),
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::OkTransaction,
        clock: ClockStubBehavior::ImmediateReady,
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
    let output = outcome.map_err(|err| format!("expected Ok, got Err({err})"))?;
    assert_eq!(
        output.chosen_stage(),
        ResolutionSourceStage::LocalCiphertextHeldCredential
    );
    assert_eq!(
        output.path_reason(),
        ResolutionPathReason::LocalCiphertextAuthorized
    );
    assert!(output.decryption_authorized());
    assert!(output.served_without_blocking_background());
    assert_eq!(output.marked_deployment_dead(), None);
    Ok(())
} // hedged_local_ciphertext_authorized_serves_verified_plaintext

/// Covers: PR-03, PR-07, BRANCH-RESOLVE-HEDGED-SWARM-CIPHERTEXT-AUTHORIZED
/// Contract: When local CAS and local ciphertext miss, SwarmCiphertextHeldCredential fetches via discovery+transport and decrypts via consumption-stage-port.
/// Arrange: CAS misses, local ciphertext absent in storage, custody held, discovery+transport ready, consumption authorizes and decrypts matching root.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: resolves Ok with SwarmCiphertextHeldCredential, SwarmCiphertextAuthorized, and decryption_authorized == true.
#[test]
fn hedged_swarm_ciphertext_authorized_serves_verified_plaintext() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x44_u8);
    let dep_id = deployment_id_with_byte(0x13_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::MissThenCommitOk(root),
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::LocalCiphertextAbsent,
        clock: ClockStubBehavior::ImmediateReady,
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
    let output = outcome.map_err(|err| format!("expected Ok, got Err({err})"))?;
    assert_eq!(
        output.chosen_stage(),
        ResolutionSourceStage::SwarmCiphertextHeldCredential
    );
    assert_eq!(
        output.path_reason(),
        ResolutionPathReason::SwarmCiphertextAuthorized
    );
    assert!(output.decryption_authorized());
    assert!(output.served_without_blocking_background());
    Ok(())
} // hedged_swarm_ciphertext_authorized_serves_verified_plaintext

/// Covers: PR-03, PR-08, SI-20, BRANCH-RESOLVE-HEDGED-INGEST-NON-BLOCKING-SERVE
/// Contract: IngestSource serves verified plaintext immediately without blocking, recording consent flags strictly from Settings::consent_state.
/// Arrange: CAS misses, custody NotHeld, ingest_available == true with matching root, consent_grants == true, consent_prefetch == false.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: resolves Ok with IngestSource, served_without_blocking_background == true, decryption_authorized == false, and exact consent flags.
#[test]
fn hedged_ingest_non_blocking_serve_records_consent_flags() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x45_u8);
    let dep_id = deployment_id_with_byte(0x14_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::MissThenCommitOk(root),
        ingest: IngestStubBehavior::ServeTarball(root),
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::LocalCiphertextAbsent,
        clock: ClockStubBehavior::ImmediateReady,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::PiecesReady,
        custody: CustodyStubBehavior::NotHeld,
        consumption: ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id: dep_id,
        },
        quorum_healthy: true,
        ingest_available: true,
        consent_grants: true,
        consent_prefetch: false,
    };

    // Act
    let (outcome, _) = run_hedged(root, spec)?;

    // Assert
    let output = outcome.map_err(|err| format!("expected Ok, got Err({err})"))?;
    assert_eq!(output.chosen_stage(), ResolutionSourceStage::IngestSource);
    assert!(output.served_without_blocking_background());
    assert!(!output.decryption_authorized());
    assert!(output.background_grant_request_queued());
    assert!(!output.background_prefetch_queued());
    Ok(())
} // hedged_ingest_non_blocking_serve_records_consent_flags
