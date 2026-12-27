//! Unit tests for `concrete-resolution-stage::hedged_resolver` covering all seven `PR-09` `SynthesizeOutagePackument` branches.

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, arb_malformed_deployment_hash_card_product,
    build_deployment_hash_card_product,
};
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleCodecKind, MerkleRootForm};
use resolution_stage_port::declaration::{
    OutageAliasEvidenceKind, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageDeclarationError, ResolutionStageFinalityMode, ResolutionStageInputForm,
    ResolutionStageOperationKind, ResolutionStageOutputForm,
    SynthesizeOutagePackumentInputOverrides, build_synthesize_outage_packument_input,
};
use resolution_stage_port::error::{
    CompetingRootsReport, CompetingRootsReportParams, DefaultHedgedOnlyOperation,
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
    RemoteResolutionCallConfigOverrides, SynthesizeOutagePackumentParamsOverrides,
    SynthesizeOutagePackumentPayloadOverrides, SynthesizeOutagePackumentReturn,
    build_cache_only_resolver_deps, build_hedged_resolver_deps, build_hedged_resolver_remote_deps,
    build_remote_resolution_call_config, build_synthesize_outage_packument_params,
    build_synthesize_outage_packument_payload, synthesize_outage_packument,
};

fn outage_settings(max_versions: u16) -> Settings {
    build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
        outage_packument_max_versions: Some(max_versions),
        ..SettingsConstructorParamsOverrides::default()
    })
}

fn run_outage(
    settings: &Settings,
    plan_op: ResolutionStageOperationKind,
    include_remote: bool,
    quorum_healthy: bool,
    input_overrides: SynthesizeOutagePackumentInputOverrides,
) -> Result<SynthesizeOutagePackumentReturn, String> {
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings,
        operation_kind: plan_op,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: match settings.operating_mode() {
            ResolutionOperatingMode::DefaultHedged => {
                Some(ReleaseCompatibilitySetFormDescriptor::DualStage)
            }
            ResolutionOperatingMode::CacheOnly => None,
        },
    })
    .map_err(|err| format!("plan build failed: {err}"))?;
    let root = root_with_byte(0x51_u8);
    let dep_id = deployment_id_with_byte(0x21_u8);
    let (cas_deps, _) = make_cas_deps(CasStubBehavior::MissThenCommitOk(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::UnavailablePreEffect);
    let hashing_deps = make_hashing_deps(HashingStubBehavior::CommitRoot(root));
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);
    let local_deps = build_cache_only_resolver_deps(
        &cas_deps,
        &ingest_deps,
        &hashing_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyResolverDepsOverrides::default(),
    );
    let consumption_deps =
        make_consumption_deps(ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id: dep_id,
        });
    let quorum_deps = make_quorum_view_deps(quorum_healthy)?;
    let transport_deps = make_transport_deps(TransportStubBehavior::PiecesReady);
    let discovery_deps = make_discovery_deps(DiscoveryStubBehavior::CandidatesReady);
    let custody_deps = make_custody_deps(CustodyStubBehavior::CredentialHeld);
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
            remote_deps: Some(if include_remote {
                Some(remote_deps)
            } else {
                None
            }),
        },
    );
    let params = build_synthesize_outage_packument_params(
        settings,
        &plan,
        SynthesizeOutagePackumentParamsOverrides {
            remote_config: Some(if include_remote {
                Some(build_remote_resolution_call_config(
                    RemoteResolutionCallConfigOverrides::default(),
                ))
            } else {
                None
            }),
            ..SynthesizeOutagePackumentParamsOverrides::default()
        },
    );
    let payload =
        build_synthesize_outage_packument_payload(SynthesizeOutagePackumentPayloadOverrides {
            input: Some(build_synthesize_outage_packument_input(input_overrides)),
            ..SynthesizeOutagePackumentPayloadOverrides::default()
        });
    run_future(synthesize_outage_packument(&deps, params, payload))
}

/// Covers: SI-20, PR-09, BRANCH-OUTAGE-CACHE-ONLY-FORBIDDEN
/// Contract: synthesize_outage_packument refuses CacheOnly operating mode ahead of any inner port call.
/// Arrange: CacheOnly Settings and plan parameters with remote_deps: None.
/// Act: invoke synthesize_outage_packument.
/// Assert: returns Err(CacheOnlyModeViolation { forbidden_operation: SynthesizeOutagePackument }).
#[test]
fn outage_cache_only_mode_is_forbidden() -> Result<(), String> {
    // Arrange
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });

    // Act
    let outcome = run_outage(
        &settings,
        ResolutionStageOperationKind::ResolvePackage,
        false,
        false,
        SynthesizeOutagePackumentInputOverrides::default(),
    )?;

    // Assert
    assert_eq!(
        outcome,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                forbidden_operation: DefaultHedgedOnlyOperation::SynthesizeOutagePackument,
            },
        )))
    );
    Ok(())
} // outage_cache_only_mode_is_forbidden

/// Covers: PR-09, BRANCH-OUTAGE-PLAN-FORM-OR-DEPS-INVALID
/// Contract: synthesize_outage_packument fails closed on plan operation mismatch, unaccepted input form, or missing remote deps.
/// Arrange: DefaultHedged Settings with (a) ResolvePackage plan op, (b) CacheOnly input form, and (c) missing remote deps.
/// Act: invoke synthesize_outage_packument across all three invalid pre-dispatch conditions.
/// Assert: each resolves to StageDeclaration or Declaration error ahead of any remote call.
#[test]
fn outage_invalid_plan_form_or_missing_remote_deps_refused() -> Result<(), String> {
    // Arrange
    let settings = outage_settings(16_u16);

    // Act
    let wrong_op = run_outage(
        &settings,
        ResolutionStageOperationKind::ResolvePackage,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides::default(),
    )?;
    let wrong_form = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides {
            input_form: Some(ResolutionStageInputForm::ResolvePackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            }),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;
    let missing_remote = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        false,
        true,
        SynthesizeOutagePackumentInputOverrides::default(),
    )?;

    // Assert
    assert_eq!(
        wrong_op,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::ResolvePackage,
            },
        )))
    );
    assert!(matches!(
        wrong_form,
        Err(HedgedResolutionError::Declaration(_))
    ));
    assert_eq!(
        missing_remote,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        )))
    );
    Ok(())
} // outage_invalid_plan_form_or_missing_remote_deps_refused

/// Covers: PR-09, BRANCH-OUTAGE-VERSION-LIMIT-OUT-OF-BOUNDS
/// Contract: synthesize_outage_packument refuses empty or over-ceiling candidate_roots lists before querying ledger views.
/// Arrange: DefaultHedged Settings with outage_packument_max_versions == 2; empty list and 3-element list.
/// Act: invoke synthesize_outage_packument for both out-of-bounds lists.
/// Assert: both return OutagePackumentVersionLimitOutOfBounds with exact actual_limit and max_limit.
#[test]
fn outage_candidate_root_version_limit_out_of_bounds_refused() -> Result<(), String> {
    // Arrange
    let settings = outage_settings(2_u16);
    let three_roots = vec![
        root_with_byte(0x61_u8),
        root_with_byte(0x62_u8),
        root_with_byte(0x63_u8),
    ];

    // Act
    let empty_outcome = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides {
            candidate_roots: Some(Vec::new()),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;
    let over_outcome = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides {
            candidate_roots: Some(three_roots),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;

    // Assert
    assert_eq!(
        empty_outcome,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
                actual_limit: 0_u16,
                max_limit: 2_u16,
            },
        )))
    );
    assert_eq!(
        over_outcome,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
                actual_limit: 3_u16,
                max_limit: 2_u16,
            },
        )))
    );
    Ok(())
} // outage_candidate_root_version_limit_out_of_bounds_refused

/// Covers: PR-09, BRANCH-OUTAGE-COMPETING-ALIAS-ROOTS-REFUSED
/// Contract: CompetingRootsNoClientEvidence with >= 2 distinct roots fails closed with CompetingAliasRoots preserving presentation order after BTreeSet deduplication.
/// Arrange: DefaultHedged Settings, CompetingRootsNoClientEvidence, candidate_roots containing [r2, r1, r2].
/// Act: invoke synthesize_outage_packument.
/// Assert: returns Err(CompetingAliasRoots) with distinct roots [r2, r1] in client alias presentation order.
#[test]
fn outage_competing_alias_roots_fails_closed_with_deduped_report() -> Result<(), String> {
    // Arrange
    let settings = outage_settings(16_u16);
    let r1 = root_with_byte(0x71_u8);
    let r2 = root_with_byte(0x72_u8);
    let expected = CompetingRootsReport::try_new(CompetingRootsReportParams {
        competing_roots: vec![r2, r1],
    })
    .map_err(|err| format!("report build failed: {err}"))?;

    // Act
    let outcome = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides {
            candidate_roots: Some(vec![r2, r1, r2]),
            evidence_kind: Some(OutageAliasEvidenceKind::CompetingRootsNoClientEvidence),
            decrypted_hash_cards: Some(Vec::new()),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;

    // Assert
    assert_eq!(
        outcome,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::CompetingAliasRoots(Box::new(expected)),
        )))
    );
    Ok(())
} // outage_competing_alias_roots_fails_closed_with_deduped_report

/// Covers: PR-09, BRANCH-OUTAGE-COMPETING-EVIDENCE-SINGLE-ROOT-MISMATCH
/// Contract: CompetingRootsNoClientEvidence with fewer than 2 distinct roots is refused with CompetingRootsEvidenceMismatch.
/// Arrange: DefaultHedged Settings, CompetingRootsNoClientEvidence, candidate_roots containing duplicate [r1, r1].
/// Act: invoke synthesize_outage_packument.
/// Assert: returns Err(CompetingRootsEvidenceMismatch { evidence_kind: CompetingRootsNoClientEvidence }).
#[test]
fn outage_competing_evidence_with_single_distinct_root_refused() -> Result<(), String> {
    // Arrange
    let settings = outage_settings(16_u16);
    let r1 = root_with_byte(0x73_u8);

    // Act
    let outcome = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides {
            candidate_roots: Some(vec![r1, r1]),
            evidence_kind: Some(OutageAliasEvidenceKind::CompetingRootsNoClientEvidence),
            decrypted_hash_cards: Some(Vec::new()),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;

    // Assert
    assert_eq!(
        outcome,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch {
                evidence_kind: OutageAliasEvidenceKind::CompetingRootsNoClientEvidence,
            },
        )))
    );
    Ok(())
} // outage_competing_evidence_with_single_distinct_root_refused

/// Covers: PR-09, BRANCH-OUTAGE-SYNTHESIS-SUCCEEDS
/// Contract: SignedStatementMatchingIntegrity or DecryptedTarballIntegrityMatch with valid hash cards and healthy quorum emits SynthesizedOutagePackumentOutput with dist_tags_best_effort == true.
/// Arrange: DefaultHedged Settings, healthy quorum view, valid hash card, SignedStatementMatchingIntegrity, candidate roots [r1, r2].
/// Act: invoke synthesize_outage_packument.
/// Assert: resolves Ok with resolved_roots == [r1, r2], dist_tags_best_effort() == true, and empty competing_roots.
#[test]
fn outage_synthesis_succeeds_with_verified_quorum_and_hash_cards() -> Result<(), String> {
    // Arrange
    let settings = outage_settings(16_u16);
    let r1 = root_with_byte(0x74_u8);
    let r2 = root_with_byte(0x75_u8);
    let valid_card =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides::default());

    // Act
    let outcome = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides {
            candidate_roots: Some(vec![r1, r2]),
            evidence_kind: Some(OutageAliasEvidenceKind::SignedStatementMatchingIntegrity),
            decrypted_hash_cards: Some(vec![valid_card]),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;

    // Assert
    let output = outcome.map_err(|err| format!("expected Ok, got Err({err})"))?;
    assert!(matches!(
        output.output_form(),
        ResolutionStageOutputForm::SynthesizedOutagePackument {
            dist_tags_best_effort: true,
            ..
        }
    ));
    assert_eq!(output.resolved_roots(), &[r1, r2]);
    assert_eq!(
        output.evidence_kind(),
        OutageAliasEvidenceKind::SignedStatementMatchingIntegrity
    );
    assert!(output.dist_tags_best_effort());
    assert!(output.competing_roots().is_empty());
    Ok(())
} // outage_synthesis_succeeds_with_verified_quorum_and_hash_cards

/// Covers: PR-09, BRANCH-OUTAGE-INNER-PORT-OR-RECEIPT-ERROR
/// Contract: Quorum-view failure surfaces HedgedResolutionError::QuorumView unchanged, and malformed hash-card receipts map to PlaintextIntegrityMismatch.
/// Arrange: (a) unhealthy quorum deps; (b) healthy quorum deps with a malformed hash card.
/// Act: invoke synthesize_outage_packument for both failure cases.
/// Assert: (a) returns Err(HedgedResolutionError::QuorumView(_)); (b) returns Err(PlaintextIntegrityMismatch).
#[test]
fn outage_quorum_error_and_malformed_hash_card_receipt_surface_correctly() -> Result<(), String> {
    // Arrange
    let settings = outage_settings(16_u16);
    let r1: CtMerkle512Root = root_with_byte(0x76_u8);
    let mut runner = TestRunner::deterministic();
    let malformed_card = arb_malformed_deployment_hash_card_product(
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
    )
    .new_tree(&mut runner)
    .map_err(|err| format!("malformed hash card strategy failed: {err}"))?
    .current();

    // Act
    let quorum_err = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        false,
        SynthesizeOutagePackumentInputOverrides {
            candidate_roots: Some(vec![r1]),
            evidence_kind: Some(OutageAliasEvidenceKind::SignedStatementMatchingIntegrity),
            decrypted_hash_cards: Some(Vec::new()),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;
    let receipt_err = run_outage(
        &settings,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        true,
        true,
        SynthesizeOutagePackumentInputOverrides {
            candidate_roots: Some(vec![r1]),
            evidence_kind: Some(OutageAliasEvidenceKind::SignedStatementMatchingIntegrity),
            decrypted_hash_cards: Some(vec![malformed_card]),
            ..SynthesizeOutagePackumentInputOverrides::default()
        },
    )?;

    // Assert
    assert!(matches!(
        quorum_err,
        Err(HedgedResolutionError::QuorumView(_))
    ));
    assert_eq!(
        receipt_err,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: r1,
                source_stage: ResolutionSourceStage::LocalPlaintextCas,
            },
        )))
    );
    Ok(())
} // outage_quorum_error_and_malformed_hash_card_receipt_surface_correctly
