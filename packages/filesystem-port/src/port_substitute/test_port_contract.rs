//! Unit tests for [`super::run_filesystem_port_contract`] across invalid runner bounds, baseline call violations, collaborator failures, protocol check violations, and end-to-end passing verification.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, SettlementOutcomeRecordVersion,
    build_execution_stage_idempotency_key, build_fencing_token,
};

use crate::call::{
    FilesystemCallValidationError, FilesystemConsumerContractError, FilesystemContractCheckKind,
    FilesystemProducerContractError, MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
    MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES, MockFilesystemPortMode, build_mock_filesystem_port,
};
use crate::declaration::{
    FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor,
    FilesystemStagePlanParamsOverrides, PrincipalPermissionFormDescriptor,
    build_filesystem_finality_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemError, FilesystemErrorNewParams, FilesystemIdentityHolderScope,
    FilesystemMutatingOperationKind, FilesystemPostCustodyDisposition, FilesystemStageErrorContext,
    FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
    FilesystemStageScopeContext, FilesystemTypedFailure, build_filesystem_error,
};

use super::test_harness::poll_ready;
use super::{
    CorruptContractTargetFuture, CorruptContractTargetParams, CorruptContractTargetPayload,
    FilesystemPortContractCheck, FilesystemPortContractRunnerDepsOverrides,
    FilesystemPortContractRunnerParamsOverrides, FilesystemPortContractRunnerPayloadOverrides,
    FilesystemPortContractViolation, FilesystemSubstituteSubjectFactory,
    IFilesystemPortContractFixtureController, IFilesystemPortContractSubjectFactory,
    InspectContractStagingArtifactFuture, InspectContractStagingArtifactParams,
    InspectContractStagingArtifactPayload, PrepareFilesystemContractSubjectFuture,
    PrepareFilesystemContractSubjectParams, PrepareFilesystemContractSubjectPayload,
    PreparedFilesystemContractSubjectOverrides, SeedContractStagingArtifactFuture,
    SeedContractStagingArtifactParams, SeedContractStagingArtifactPayload,
    build_filesystem_port_contract_runner_deps, build_filesystem_port_contract_runner_params,
    build_filesystem_port_contract_runner_payload, build_filesystem_port_substitute,
    build_filesystem_substitute_subject_factory, build_prepared_filesystem_contract_subject,
    run_filesystem_port_contract,
};

struct FailingSubjectFactory;

impl IFilesystemPortContractSubjectFactory for FailingSubjectFactory {
    fn prepare_contract_subject<'a>(
        &'a self,
        _params: PrepareFilesystemContractSubjectParams,
        _payload: PrepareFilesystemContractSubjectPayload,
    ) -> PrepareFilesystemContractSubjectFuture<'a> {
        Box::pin(std::future::ready(Err(build_filesystem_error(
            Default::default(),
        ))))
    }
}

struct FailingFixtureController;

impl IFilesystemPortContractFixtureController for FailingFixtureController {
    fn seed_staging_artifact<'a>(
        &'a self,
        _params: SeedContractStagingArtifactParams,
        _payload: SeedContractStagingArtifactPayload,
    ) -> SeedContractStagingArtifactFuture<'a> {
        Box::pin(std::future::ready(Err(build_filesystem_error(
            Default::default(),
        ))))
    }

    fn inspect_staging_artifact<'a>(
        &'a self,
        _params: InspectContractStagingArtifactParams,
        _payload: InspectContractStagingArtifactPayload,
    ) -> InspectContractStagingArtifactFuture<'a> {
        Box::pin(std::future::ready(Err(build_filesystem_error(
            Default::default(),
        ))))
    }

    fn corrupt_target_or_permission<'a>(
        &'a self,
        _params: CorruptContractTargetParams,
        _payload: CorruptContractTargetPayload,
    ) -> CorruptContractTargetFuture<'a> {
        Box::pin(std::future::ready(Err(build_filesystem_error(
            Default::default(),
        ))))
    }
}

struct BaselineDefectiveSubjectFactory {
    inner: FilesystemSubstituteSubjectFactory,
    mode: MockFilesystemPortMode,
}

impl IFilesystemPortContractSubjectFactory for BaselineDefectiveSubjectFactory {
    fn prepare_contract_subject<'a>(
        &'a self,
        params: PrepareFilesystemContractSubjectParams,
        payload: PrepareFilesystemContractSubjectPayload,
    ) -> PrepareFilesystemContractSubjectFuture<'a> {
        let _ = &self.inner;
        let _ = payload;
        let port = build_mock_filesystem_port(crate::call::MockFilesystemPortOverrides {
            declaration: Some(params.declaration.clone()),
            mode: Some(self.mode),
            ..Default::default()
        });
        let controller = build_filesystem_port_substitute(
            super::FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(params.declaration.clone()),
                ..Default::default()
            },
        );
        Box::pin(std::future::ready(Ok(
            build_prepared_filesystem_contract_subject(
                Arc::new(port),
                Arc::new(controller),
                PreparedFilesystemContractSubjectOverrides {
                    declaration: Some(params.declaration),
                },
            ),
        )))
    }
}

struct FailingFixtureAfterBaselineFactory {
    inner: FilesystemSubstituteSubjectFactory,
    prep_count: AtomicUsize,
}

impl IFilesystemPortContractSubjectFactory for FailingFixtureAfterBaselineFactory {
    fn prepare_contract_subject<'a>(
        &'a self,
        params: PrepareFilesystemContractSubjectParams,
        payload: PrepareFilesystemContractSubjectPayload,
    ) -> PrepareFilesystemContractSubjectFuture<'a> {
        let count = self.prep_count.fetch_add(1, Ordering::Relaxed);
        let fut = self.inner.prepare_contract_subject(params, payload);
        Box::pin(async move {
            let mut prepared = fut.await?;
            if count >= 4 {
                prepared.fixture_controller = Arc::new(FailingFixtureController);
            }
            Ok(prepared)
        })
    }
}

struct MismatchedOrEchoSubjectFactory {
    inner: FilesystemSubstituteSubjectFactory,
    prep_count: AtomicUsize,
}

impl IFilesystemPortContractSubjectFactory for MismatchedOrEchoSubjectFactory {
    fn prepare_contract_subject<'a>(
        &'a self,
        params: PrepareFilesystemContractSubjectParams,
        payload: PrepareFilesystemContractSubjectPayload,
    ) -> PrepareFilesystemContractSubjectFuture<'a> {
        let count = self.prep_count.fetch_add(1, Ordering::Relaxed);
        let decl = params.declaration.clone();
        let fut = self.inner.prepare_contract_subject(params, payload);
        Box::pin(async move {
            let mut prepared = fut.await?;
            // Let baseline producer/consumer pass, then inject stateless ConformantEcho mock
            // on check 2 (HolderScopeIsolationAndConfinement) so isolation/state invariants fail.
            if count >= 2 {
                let stateless =
                    build_mock_filesystem_port(crate::call::MockFilesystemPortOverrides {
                        declaration: Some(decl),
                        mode: Some(MockFilesystemPortMode::ConformantEcho),
                        ..Default::default()
                    });
                prepared.port = Arc::new(stateless);
            }
            Ok(prepared)
        })
    }
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-PORT-CONTRACT-INVALID-RUNNER-BOUNDS
/// Contract: run_filesystem_port_contract rejects sample_case_count outside 1..=256 and initial_unix_millis == 0 ahead of subject preparation.
/// Arrange: FailingSubjectFactory paired with sample_case_count 0, sample_case_count 257, and initial_unix_millis 0.
/// Act: invoke run_filesystem_port_contract for each invalid configuration.
/// Assert: returns SampleCaseCountOutOfBounds and ZeroInitialTimestampConfigured without calling subject_factory.
#[test]
fn port_contract_rejects_out_of_bounds_sample_count_and_zero_timestamp() {
    // Arrange
    let deps = build_filesystem_port_contract_runner_deps(
        Arc::new(FailingSubjectFactory),
        Default::default(),
    );
    let payload = build_filesystem_port_contract_runner_payload(Default::default());

    // Act
    let zero_samples = poll_ready(run_filesystem_port_contract(
        &deps,
        build_filesystem_port_contract_runner_params(
            super::FilesystemPortContractRunnerParamsOverrides {
                sample_case_count: Some(0),
                ..Default::default()
            },
        ),
        payload,
    ));
    let over_samples = poll_ready(run_filesystem_port_contract(
        &deps,
        build_filesystem_port_contract_runner_params(
            super::FilesystemPortContractRunnerParamsOverrides {
                sample_case_count: Some(MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES + 1),
                ..Default::default()
            },
        ),
        payload,
    ));
    let zero_ts = poll_ready(run_filesystem_port_contract(
        &deps,
        build_filesystem_port_contract_runner_params(
            super::FilesystemPortContractRunnerParamsOverrides {
                sample_case_count: Some(1),
                initial_unix_millis: Some(0),
                ..Default::default()
            },
        ),
        payload,
    ));

    // Assert
    assert_eq!(
        zero_samples,
        Err(
            FilesystemPortContractViolation::SampleCaseCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
            }
        )
    );
    assert_eq!(
        over_samples,
        Err(
            FilesystemPortContractViolation::SampleCaseCountOutOfBounds {
                actual_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES + 1,
                min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
            }
        )
    );
    assert_eq!(
        zero_ts,
        Err(FilesystemPortContractViolation::ZeroInitialTimestampConfigured)
    );
} // port_contract_rejects_out_of_bounds_sample_count_and_zero_timestamp

/// Covers: SI-05@v2, PR-04@v2, BRANCH-PORT-CONTRACT-BASELINE-CALL-VIOLATION, BRANCH-PORT-CONTRACT-SUBJECT-FIXTURE-OR-COLLABORATOR-FAILURE, BRANCH-PORT-CONTRACT-PROTOCOL-CHECK-VIOLATION
/// Contract: run_filesystem_port_contract surfaces baseline producer/consumer contract violations intact, propagates subject preparation and fixture control failures naming the active check, and detects stateful protocol/invariant violations.
/// Arrange: defective subject factories injecting EmitMismatchedOutputForm, AdmitUnacceptedOrOutsideBound, FailingSubjectFactory, FailingFixtureAfterBaselineFactory, and stateless MismatchedOrEchoSubjectFactory.
/// Act: execute run_filesystem_port_contract against each defective factory with sample_case_count == 1.
/// Assert: each run halts with ProducerBaselineContract, ConsumerBaselineContract, SubjectPreparation, FixtureControl, or a stateful protocol violation naming the violated check.
#[test]
fn port_contract_surfaces_baseline_collaborator_and_protocol_violations() {
    // Arrange
    let params =
        build_filesystem_port_contract_runner_params(FilesystemPortContractRunnerParamsOverrides {
            sample_case_count: Some(1),
            deterministic_seed: Some([0x33_u8; 32]),
            ..Default::default()
        });
    let payload =
        build_filesystem_port_contract_runner_payload(FilesystemPortContractRunnerPayloadOverrides);

    let prod_bad_deps = build_filesystem_port_contract_runner_deps(
        Arc::new(BaselineDefectiveSubjectFactory {
            inner: build_filesystem_substitute_subject_factory(Default::default()),
            mode: MockFilesystemPortMode::EmitMismatchedOutputForm,
        }),
        FilesystemPortContractRunnerDepsOverrides,
    );
    let cons_bad_deps = build_filesystem_port_contract_runner_deps(
        Arc::new(BaselineDefectiveSubjectFactory {
            inner: build_filesystem_substitute_subject_factory(Default::default()),
            mode: MockFilesystemPortMode::AdmitUnacceptedOrOutsideBound,
        }),
        FilesystemPortContractRunnerDepsOverrides,
    );
    let subj_fail_deps = build_filesystem_port_contract_runner_deps(
        Arc::new(FailingSubjectFactory),
        FilesystemPortContractRunnerDepsOverrides,
    );
    let fixture_fail_deps = build_filesystem_port_contract_runner_deps(
        Arc::new(FailingFixtureAfterBaselineFactory {
            inner: build_filesystem_substitute_subject_factory(Default::default()),
            prep_count: AtomicUsize::new(0),
        }),
        FilesystemPortContractRunnerDepsOverrides,
    );
    let proto_fail_deps = build_filesystem_port_contract_runner_deps(
        Arc::new(MismatchedOrEchoSubjectFactory {
            inner: build_filesystem_substitute_subject_factory(Default::default()),
            prep_count: AtomicUsize::new(0),
        }),
        FilesystemPortContractRunnerDepsOverrides,
    );

    // Act
    let prod_err = poll_ready(run_filesystem_port_contract(
        &prod_bad_deps,
        params,
        payload,
    ))
    .expect_err("mismatched output form fails baseline producer contract");
    let cons_err = poll_ready(run_filesystem_port_contract(
        &cons_bad_deps,
        params,
        payload,
    ))
    .expect_err("admitting unaccepted descriptors fails baseline consumer contract");
    let subj_err = poll_ready(run_filesystem_port_contract(
        &subj_fail_deps,
        params,
        payload,
    ))
    .expect_err("subject factory error surfaces SubjectPreparation");
    let fix_err = poll_ready(run_filesystem_port_contract(
        &fixture_fail_deps,
        params,
        payload,
    ))
    .expect_err("fixture controller error surfaces FixtureControl");
    let proto_err = poll_ready(run_filesystem_port_contract(
        &proto_fail_deps,
        params,
        payload,
    ))
    .expect_err("stateless mock fails stateful isolation check");

    // Assert
    let resumable = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        compensable_wiring: Some(None),
        crash_repetition_policy: Some(FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence),
        outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
        can_refuse_after_admission: Some(true),
        refusal_can_follow_effect: Some(false),
    });
    let expected_dir_plan =
        build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
            operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
            expected_input_forms: Some(build_filesystem_input_slot_forms(
                FilesystemInputSlotFormsOverrides {
                    target_path_form: Some(FilesystemPathFormDescriptor::RootDirectory {
                        holder_scope: FilesystemHolderScope::ConfigurationStore,
                        includes_same_volume_staging_dir: true,
                    }),
                    principal_permission_form: Some(
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    ),
                    atomic_write_form: Some(None),
                    single_use_input_form: Some(None),
                    merkle_root_form: Some(None),
                },
            )),
            effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
            admits_crash_repetition: Some(true),
            max_io_bytes: Some(0),
            call_deadline_millis: Some(5_000),
        });
    let expected_disagreement = FilesystemCallValidationError::EmittedOutputFormDisagreement {
        expected: FilesystemOutputFormDescriptor::from_admitted_stage(&expected_dir_plan),
        actual: FilesystemOutputFormDescriptor::from_admitted_stage(
            &build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
                ..Default::default()
            }),
        ),
    };
    let mut first_cid = [0x33_u8; 32];
    first_cid[0] = 0x32_u8;
    let mut first_sid = [0x3C_u8; 64];
    first_sid[..32].copy_from_slice(&first_cid);
    first_sid[32..40].copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    let first_exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some(first_cid),
            stage_identity_digest: Some(first_sid),
            issued_at_unix_millis: Some(1_700_000_000_001),
        },
    );
    let first_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let expected_prod_inner = FilesystemProducerContractError::UnexpectedCallFailure {
        check_kind: FilesystemContractCheckKind::FreshProducerConformance,
        plan_params: expected_dir_plan,
        error: Box::new(FilesystemError::new(FilesystemErrorNewParams {
            stage_context: FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
                scope: FilesystemStageScopeContext::IdentityPartitioned {
                    holder_scope: FilesystemIdentityHolderScope::Configuration,
                    optional_principal_id: None,
                },
                operation: FilesystemStageOperationContext::KeyedMutation {
                    operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
                    idempotency_key: first_exec_key,
                    optional_fencing_token: Some(first_token),
                },
                optional_member_identifier: Some(FilesystemIdentifier::Os),
            }),
            failure: FilesystemTypedFailure::PostCustodyMember {
                disposition: FilesystemPostCustodyDisposition::SettledPostEffect,
                source: Box::new(expected_disagreement.clone()),
            },
        })),
    };
    let downcast_prod = prod_err
        .source()
        .and_then(|s| s.downcast_ref::<FilesystemProducerContractError>());
    assert_eq!(downcast_prod, Some(&expected_prod_inner));
    if let Some(FilesystemProducerContractError::UnexpectedCallFailure { error, .. }) =
        downcast_prod
    {
        assert_eq!(
            error.downcast_member_source_ref::<FilesystemCallValidationError>(),
            Some(&expected_disagreement)
        );
    }
    assert_eq!(
        prod_err,
        FilesystemPortContractViolation::ProducerBaselineContract(Box::new(expected_prod_inner))
    );

    let expected_cons_inner = FilesystemConsumerContractError::UnacceptedDescriptorAdmitted {
        check_kind: FilesystemContractCheckKind::UnacceptedDescriptorRefusal,
        plan_params: expected_dir_plan,
    };
    assert_eq!(
        cons_err
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemConsumerContractError>()),
        Some(&expected_cons_inner)
    );
    assert_eq!(
        cons_err,
        FilesystemPortContractViolation::ConsumerBaselineContract(Box::new(expected_cons_inner))
    );

    let expected_default_fs_err = build_filesystem_error(Default::default());
    assert_eq!(
        subj_err
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>()),
        Some(&expected_default_fs_err)
    );
    assert_eq!(
        subj_err,
        FilesystemPortContractViolation::SubjectPreparation {
            check: FilesystemPortContractCheck::ProducerAndConsumerBaselineConformance,
            source: Box::new(build_filesystem_error(Default::default())),
        }
    );
    assert_eq!(
        fix_err
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>()),
        Some(&expected_default_fs_err)
    );
    assert_eq!(
        fix_err,
        FilesystemPortContractViolation::FixtureControl {
            check: FilesystemPortContractCheck::PrincipalPermissionPostureAndWidenedAccessRefusal,
            source: Box::new(build_filesystem_error(Default::default())),
        }
    );
    assert_eq!(
        proto_err,
        FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check: FilesystemPortContractCheck::HolderScopeIsolationAndConfinement,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        }
    );
} // port_contract_surfaces_baseline_collaborator_and_protocol_violations

/// Covers: SI-05@v2, PR-04@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_filesystem_port_contract verifies all ten FilesystemPortContractCheck checks end-to-end against FilesystemSubstituteSubjectFactory without wall-clock sleeps.
/// Arrange: valid FilesystemSubstituteSubjectFactory wrapped in FilesystemPortContractRunnerDeps with sample_case_count == 2 and initial_unix_millis == 1_700_000_000_000.
/// Act: invoke run_filesystem_port_contract and poll the returned boxed Send future to completion.
/// Assert: resolves to Ok(FilesystemPortContractReport) with member_identifier == Os, verified_check_count == 10, and verified_case_count >= 38.
#[test]
fn port_contract_passes_all_ten_checks_against_filesystem_port_substitute() {
    // Arrange
    let factory = build_filesystem_substitute_subject_factory(Default::default());
    let deps = build_filesystem_port_contract_runner_deps(Arc::new(factory), Default::default());
    let params =
        build_filesystem_port_contract_runner_params(FilesystemPortContractRunnerParamsOverrides {
            sample_case_count: Some(2),
            deterministic_seed: Some([0x7C_u8; 32]),
            ..Default::default()
        });
    let payload =
        build_filesystem_port_contract_runner_payload(FilesystemPortContractRunnerPayloadOverrides);

    // Act
    let report = poll_ready(run_filesystem_port_contract(&deps, params, payload))
        .expect("all ten port-contract checks pass against FilesystemPortSubstitute");

    // Assert
    assert_eq!(report.member_identifier, FilesystemIdentifier::Os);
    assert_eq!(report.verified_check_count, 10);
    assert!(report.verified_case_count >= 38);
} // port_contract_passes_all_ten_checks_against_filesystem_port_substitute
