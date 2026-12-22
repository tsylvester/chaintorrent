//! Unit tests proving independence reports, active health outputs, output projections, and error display.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ActiveHealthProbeStatus, AssetIndependenceState, HealthProbeComponent,
    IndependencePendingReason, MAX_PROJECT_INDEPENDENCE_ASSETS, OutageAliasEvidenceKind,
    ResolutionOperatingMode, ResolutionSourceStage, ResolutionStageDeclarationDomain,
    ResolutionStageOperationKind,
};
use super::interface_forms_and_policies::ResolutionStageOutputForm;
use super::interface_outputs_and_error::{
    AssetIndependenceReport, EvaluatedIndependenceHealthOutput, ResolutionStageDeclarationError,
    ResolutionStageOutput,
};
use super::mock_outputs::{
    AssetIndependenceReportConstructorParamsOverrides,
    EvaluatedIndependenceHealthOutputConstructorParamsOverrides, build_asset_independence_report,
    build_asset_independence_report_constructor_params, build_enqueued_grant_request_batch_output,
    build_evaluated_independence_health_output,
    build_evaluated_independence_health_output_constructor_params,
    build_prefetched_set_match_output, build_resolved_package_output,
    build_synthesized_outage_packument_output,
};

/// Covers: PR-12, SI-13, SI-20, BRANCH-ASSET-INDEPENDENCE-STATE-MISMATCH, BRANCH-ASSET-INDEPENDENCE-VALID, BRANCH-HEALTH-OUTPUT-FORM-OR-COUNT-VIOLATION, BRANCH-HEALTH-OUTPUT-PROJECT-INDEPENDENCE-MISMATCH, BRANCH-HEALTH-OUTPUT-READINESS-MISMATCH, BRANCH-HEALTH-OUTPUT-VALID
/// Contract: `AssetIndependenceReport::try_new` and `EvaluatedIndependenceHealthOutput::try_new` enforce `PR-12` independence state invariants, lockfile asset bounds, and `SI-13` active end-to-end readiness probe agreement.
/// Arrange: table of mismatched asset states, valid independent/pending/cache-only asset reports, oversized/empty health outputs, and mismatched independence/readiness flags.
/// Act: invoke `AssetIndependenceReport::try_new` and `EvaluatedIndependenceHealthOutput::try_new` across all cases.
/// Assert: every invalid case returns the exact whole `ResolutionStageDeclarationError` and valid cases admit cleanly.
#[test]
fn independence_report_and_health_output_try_new_enforce_pr12_and_si13() {
    // Arrange
    let asset_error_cases = [
        (
            "BRANCH-ASSET-INDEPENDENCE-STATE-MISMATCH independent missing flag",
            build_asset_independence_report_constructor_params(
                AssetIndependenceReportConstructorParamsOverrides {
                    credential_held: Some(false),
                    state: Some(AssetIndependenceState::Independent),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::AssetIndependenceStateMismatch {
                state: AssetIndependenceState::Independent,
            },
        ),
        (
            "BRANCH-ASSET-INDEPENDENCE-STATE-MISMATCH independent with pending reasons",
            build_asset_independence_report_constructor_params(
                AssetIndependenceReportConstructorParamsOverrides {
                    state: Some(AssetIndependenceState::Independent),
                    pending_reasons: Some(BTreeSet::from([IndependencePendingReason::Quota])),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::AssetIndependenceStateMismatch {
                state: AssetIndependenceState::Independent,
            },
        ),
        (
            "BRANCH-ASSET-INDEPENDENCE-STATE-MISMATCH pending with all flags true",
            build_asset_independence_report_constructor_params(
                AssetIndependenceReportConstructorParamsOverrides {
                    state: Some(AssetIndependenceState::Pending),
                    pending_reasons: Some(BTreeSet::from([IndependencePendingReason::NoHolder])),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::AssetIndependenceStateMismatch {
                state: AssetIndependenceState::Pending,
            },
        ),
        (
            "BRANCH-ASSET-INDEPENDENCE-STATE-MISMATCH pending with empty reasons",
            build_asset_independence_report_constructor_params(
                AssetIndependenceReportConstructorParamsOverrides {
                    set_matched: Some(false),
                    state: Some(AssetIndependenceState::Pending),
                    pending_reasons: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::AssetIndependenceStateMismatch {
                state: AssetIndependenceState::Pending,
            },
        ),
        (
            "BRANCH-ASSET-INDEPENDENCE-STATE-MISMATCH cache_only with pending reasons",
            build_asset_independence_report_constructor_params(
                AssetIndependenceReportConstructorParamsOverrides {
                    state: Some(AssetIndependenceState::CacheOnlyNotApplicable),
                    pending_reasons: Some(BTreeSet::from([IndependencePendingReason::Policy])),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::AssetIndependenceStateMismatch {
                state: AssetIndependenceState::CacheOnlyNotApplicable,
            },
        ),
    ];

    let over_assets_len = usize::from(MAX_PROJECT_INDEPENDENCE_ASSETS)
        .checked_add(1)
        .expect("MAX_PROJECT_INDEPENDENCE_ASSETS + 1 fits in usize");
    let sample_report = build_asset_independence_report(Default::default());
    let over_assets = vec![sample_report; over_assets_len];

    let health_error_cases = [
        (
            "BRANCH-HEALTH-OUTPUT-FORM-OR-COUNT-VIOLATION wrong form",
            build_evaluated_independence_health_output_constructor_params(
                EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                    output_form: Some(ResolutionStageOutputForm::SynthesizedOutagePackument {
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        dist_tags_best_effort: true,
                    }),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OutputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::EvaluateIndependenceHealth,
                actual_operation: ResolutionStageOperationKind::SynthesizeOutagePackument,
            },
        ),
        (
            "BRANCH-HEALTH-OUTPUT-FORM-OR-COUNT-VIOLATION oversized assets",
            build_evaluated_independence_health_output_constructor_params(
                EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                    asset_reports: Some(over_assets),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::ProjectAssetCountExceedsMaximum {
                actual_count: over_assets_len,
                max_count: usize::from(MAX_PROJECT_INDEPENDENCE_ASSETS),
            },
        ),
        (
            "BRANCH-HEALTH-OUTPUT-FORM-OR-COUNT-VIOLATION empty probes",
            build_evaluated_independence_health_output_constructor_params(
                EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                    component_probes: Some(BTreeMap::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyHealthProbeComponents,
        ),
        (
            "BRANCH-HEALTH-OUTPUT-PROJECT-INDEPENDENCE-MISMATCH",
            build_evaluated_independence_health_output_constructor_params(
                EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                    project_independent: Some(false),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::ProjectIndependenceFlagMismatch {
                expected_independent: true,
                actual_independent: false,
            },
        ),
        (
            "BRANCH-HEALTH-OUTPUT-READINESS-MISMATCH nonfunctional probe",
            build_evaluated_independence_health_output_constructor_params(
                EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                    component_probes: Some(BTreeMap::from([(
                        HealthProbeComponent::PlaintextCas,
                        ActiveHealthProbeStatus::NotReadyEndpointNonfunctional,
                    )])),
                    overall_ready: Some(true),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::ActiveHealthReadinessFlagMismatch {
                expected_ready: false,
                actual_ready: true,
            },
        ),
        (
            "BRANCH-HEALTH-OUTPUT-READINESS-MISMATCH zero admitted component in cache_only",
            build_evaluated_independence_health_output_constructor_params(
                EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    component_probes: Some(BTreeMap::from([(
                        HealthProbeComponent::LedgerQuorum,
                        ActiveHealthProbeStatus::SkippedCacheOnlyBypass,
                    )])),
                    overall_ready: Some(true),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::ActiveHealthReadinessFlagMismatch {
                expected_ready: false,
                actual_ready: true,
            },
        ),
    ];

    // Act & Assert
    for (case, params, expected_error) in asset_error_cases {
        assert_eq!(
            AssetIndependenceReport::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let valid_pending =
        AssetIndependenceReport::try_new(build_asset_independence_report_constructor_params(
            AssetIndependenceReportConstructorParamsOverrides {
                set_matched: Some(false),
                state: Some(AssetIndependenceState::Pending),
                pending_reasons: Some(BTreeSet::from([
                    IndependencePendingReason::SetMatchRefetchPending,
                ])),
                ..Default::default()
            },
        ))
        .expect("BRANCH-ASSET-INDEPENDENCE-VALID: pending asset");
    assert_eq!(valid_pending.state(), AssetIndependenceState::Pending);
    assert!(!valid_pending.set_matched());
    assert_eq!(valid_pending.pending_reasons().len(), 1);

    for (case, params, expected_error) in health_error_cases {
        assert_eq!(
            EvaluatedIndependenceHealthOutput::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let valid_health = EvaluatedIndependenceHealthOutput::try_new(
        build_evaluated_independence_health_output_constructor_params(
            EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                ..Default::default()
            },
        ),
    )
    .expect("BRANCH-HEALTH-OUTPUT-VALID: cache_only active probes");
    assert_eq!(
        valid_health.operating_mode(),
        ResolutionOperatingMode::CacheOnly
    );
    assert!(!valid_health.project_independent());
    assert!(valid_health.overall_ready());
    assert_eq!(valid_health.asset_reports().len(), 1);
    assert_eq!(
        valid_health.component_probes().len(),
        HealthProbeComponent::ALL.len()
    );
} // independence_report_and_health_output_try_new_enforce_pr12_and_si13

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-OUTPUT-PROJECTIONS-AND-ERROR-DISPLAY
/// Contract: `ResolutionStageOutput` projects `operation_kind` and `output_form` for every variant, and `ResolutionStageDeclarationError` implements `Display` and `std::error::Error` across all variants with non-empty secret-free diagnostic text.
/// Arrange: all 5 `ResolutionStageOutput` variants and representative instances of every `ResolutionStageDeclarationError` variant.
/// Act: query `operation_kind`/`output_form` on outputs and format every error via `Display` and check `Error::source`.
/// Assert: every output projects its exact operation/form, and every error formats non-empty diagnostic text with `source().is_none()`.
#[test]
fn output_sum_projections_and_declaration_error_display_cover_all_variants() {
    // Arrange
    let outputs = [
        (
            ResolutionStageOutput::ResolvedPackage(build_resolved_package_output(
                Default::default(),
            )),
            ResolutionStageOperationKind::ResolvePackage,
        ),
        (
            ResolutionStageOutput::SynthesizedOutagePackument(
                build_synthesized_outage_packument_output(Default::default()),
            ),
            ResolutionStageOperationKind::SynthesizeOutagePackument,
        ),
        (
            ResolutionStageOutput::EnqueuedGrantRequestBatch(
                build_enqueued_grant_request_batch_output(Default::default()),
            ),
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        ),
        (
            ResolutionStageOutput::PrefetchedSetMatch(build_prefetched_set_match_output(
                Default::default(),
            )),
            ResolutionStageOperationKind::PrefetchSetMatch,
        ),
        (
            ResolutionStageOutput::EvaluatedIndependenceHealth(
                build_evaluated_independence_health_output(Default::default()),
            ),
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
        ),
    ];

    let all_errors = [
        ResolutionStageDeclarationError::UnknownIdentifierName {
            domain: ResolutionStageDeclarationDomain::Member,
            unrecognized_name: "bad_member".to_owned(),
        },
        ResolutionStageDeclarationError::UnknownWireCode {
            domain: ResolutionStageDeclarationDomain::Operation,
            wire_code: 0_u8,
        },
        ResolutionStageDeclarationError::CacheOnlyConsentViolation,
        ResolutionStageDeclarationError::FirstRunDoublingDisclosureRequired,
        ResolutionStageDeclarationError::HedgeDelayOutOfBounds {
            actual_millis: 0,
            min_millis: 1,
            max_millis: 30_000,
        },
        ResolutionStageDeclarationError::GrantWaitBudgetOutOfBounds {
            actual_millis: 0,
            min_millis: 1,
            max_millis: 300_000,
        },
        ResolutionStageDeclarationError::InvalidResolutionSourceSequence {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        },
        ResolutionStageDeclarationError::BlockingUpstreamServeForbidden,
        ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds {
            actual_size: 0,
            min_size: 1,
            max_size: 256,
        },
        ResolutionStageDeclarationError::BaseZeroPriceGuardRequired,
        ResolutionStageDeclarationError::MandatoryGrantExclusionPolicyDisabled,
        ResolutionStageDeclarationError::PrefetchConcurrencyOutOfBounds {
            actual_concurrency: 0,
            min_concurrency: 1,
            max_concurrency: 16,
        },
        ResolutionStageDeclarationError::MandatoryPrefetchSafetyPolicyDisabled,
        ResolutionStageDeclarationError::HealthProbeDeadlineOutOfBounds {
            actual_millis: 0,
            min_millis: 1,
            max_millis: 30_000,
        },
        ResolutionStageDeclarationError::EmptyHealthProbeComponents,
        ResolutionStageDeclarationError::CacheOnlyDisallowsRemoteHealthComponent {
            component: HealthProbeComponent::LedgerQuorum,
        },
        ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
            operating_mode: ResolutionOperatingMode::CacheOnly,
            operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
        },
        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
            operating_mode: ResolutionOperatingMode::CacheOnly,
        },
        ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
            actual_limit: 0,
            max_limit: 1_024,
        },
        ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
            domain: ResolutionStageDeclarationDomain::InputForm,
        },
        ResolutionStageDeclarationError::CompensableFinalityRequiredForPostEffectRefusal,
        ResolutionStageDeclarationError::MissingFencingTokenForReconcilableOperation {
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        },
        ResolutionStageDeclarationError::OutputFormOperationMismatch {
            expected_operation: ResolutionStageOperationKind::ResolvePackage,
            actual_operation: ResolutionStageOperationKind::PrefetchSetMatch,
        },
        ResolutionStageDeclarationError::CacheOnlyOutputViolation,
        ResolutionStageDeclarationError::PlaintextCasHitCannotRequireDecryption,
        ResolutionStageDeclarationError::CiphertextServeRequiresDecryptionAuthorization {
            stage: ResolutionSourceStage::LocalCiphertextHeldCredential,
        },
        ResolutionStageDeclarationError::DistTagsMustBeBestEffortOnOutage,
        ResolutionStageDeclarationError::CompetingRootsCountExceedsMaximum {
            actual_count: 33,
            max_count: 32,
        },
        ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch {
            evidence_kind: OutageAliasEvidenceKind::CompetingRootsNoClientEvidence,
        },
        ResolutionStageDeclarationError::SubmittedGrantBatchCountExceedsMaximum {
            actual_count: 257,
            max_count: 256,
        },
        ResolutionStageDeclarationError::AssetIndependenceStateMismatch {
            state: AssetIndependenceState::Independent,
        },
        ResolutionStageDeclarationError::ProjectAssetCountExceedsMaximum {
            actual_count: 16_385,
            max_count: 16_384,
        },
        ResolutionStageDeclarationError::ProjectIndependenceFlagMismatch {
            expected_independent: true,
            actual_independent: false,
        },
        ResolutionStageDeclarationError::ActiveHealthReadinessFlagMismatch {
            expected_ready: true,
            actual_ready: false,
        },
    ];

    // Act & Assert
    for (output, expected_op) in outputs {
        assert_eq!(output.operation_kind(), expected_op);
        assert_eq!(output.output_form().operation_kind(), expected_op);
    }

    for err in &all_errors {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty(), "empty Display for {err:?}");
        assert!(
            err.source().is_none(),
            "declaration error has no nested source"
        );
    }
} // output_sum_projections_and_declaration_error_display_cover_all_variants
