//! Unit tests for `run_seed_host_port_contract` across invalid params, baseline/subject/clock/fault/protocol violations, live-service profile, and full 7-check runs on both `Owned` and `Rqbit`.

use std::collections::BTreeSet;
use std::future::ready;
use std::sync::Arc;

use crate::call::{
    MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, SeedHostContractEntryMode, SeedHostContractError,
};
use crate::declaration::{
    SeedHostDeclaration, SeedHostDeclarationOverrides, SeedHostIdentifier, SeedHostOperationKind,
    build_seed_host_declaration,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
};

use super::interface::{
    ChallengeFaultStaged, ISeedHostPortContractFaultInjector, ISeedHostPortContractSubjectFactory,
    InFlightInterruptionStaged, InterruptInFlightStageFuture, InterruptInFlightStageParams,
    InterruptInFlightStagePayload, PrepareSeedHostContractSubjectFuture,
    PrepareSeedHostContractSubjectParams, PrepareSeedHostContractSubjectPayload,
    PreparedSeedHostContractSubject, ReadPortSubjectDeclarationParams,
    ReadPortSubjectDeclarationPayload, SeedHostPortContractCheck, SeedHostPortContractError,
    SeedHostPortContractProfile, SeedHostSubstituteHarness, StageContractChallengeFaultFuture,
    StageContractChallengeFaultParams, StageContractChallengeFaultPayload,
};
use super::mock::{
    SeedHostPortContractPayloadOverrides, SeedHostPortContractRunnerDepsOverrides,
    SeedHostPortContractRunnerParamsOverrides, SeedHostSubstituteHarnessConstructorParamsOverrides,
    build_seed_host_port_contract_payload, build_seed_host_port_contract_runner_deps,
    build_seed_host_port_contract_runner_params, build_seed_host_substitute_harness,
    mock_run_seed_host_port_contract,
};
use super::run_seed_host_port_contract;
use super::test::block_on_ready;

struct NoFaultInjectorFactory {
    inner: SeedHostSubstituteHarness,
}

impl ISeedHostPortContractSubjectFactory for NoFaultInjectorFactory {
    fn read_subject_declaration(
        &self,
        params: ReadPortSubjectDeclarationParams,
        payload: ReadPortSubjectDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.inner.read_subject_declaration(params, payload)
    }

    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareSeedHostContractSubjectParams,
        payload: PrepareSeedHostContractSubjectPayload,
    ) -> PrepareSeedHostContractSubjectFuture<'a> {
        let fut = self.inner.prepare_port_contract_subject(params, payload);
        Box::pin(async move {
            let mut prepared = fut.await?;
            prepared.fault_injector = None;
            Ok(prepared)
        })
    }

    fn materialize_subject_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        self.inner
            .materialize_subject_merkle_fixture(params, payload)
    }
}

struct FailingPrepareFactory {
    declaration: SeedHostDeclaration,
}

impl ISeedHostPortContractSubjectFactory for FailingPrepareFactory {
    fn read_subject_declaration(
        &self,
        _params: ReadPortSubjectDeclarationParams,
        _payload: ReadPortSubjectDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.declaration.clone()
    }

    fn prepare_port_contract_subject<'a>(
        &'a self,
        _params: PrepareSeedHostContractSubjectParams,
        _payload: PrepareSeedHostContractSubjectPayload,
    ) -> PrepareSeedHostContractSubjectFuture<'a> {
        let err = SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            cause: SeedHostInfallibleCause::UnselectedIdentifier {
                identifier: self.declaration.member_id(),
                attribute_member_id: true,
                unconsumed_single_use_ticket: None,
            },
        });
        Box::pin(ready(Err(err)))
    }

    fn materialize_subject_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        Box::pin(ready(
            crate::call::build_structural_seed_host_merkle_fixture(params, payload),
        ))
    }
}

struct NoOpFaultInjector;

impl ISeedHostPortContractFaultInjector for NoOpFaultInjector {
    fn stage_challenge_fault<'a>(
        &'a self,
        params: StageContractChallengeFaultParams,
        _payload: StageContractChallengeFaultPayload,
    ) -> StageContractChallengeFaultFuture<'a> {
        Box::pin(ready(Ok(ChallengeFaultStaged {
            mode: params.mode,
            object_role: params.object_role,
        })))
    }

    fn interrupt_next_in_flight_stage<'a>(
        &'a self,
        params: InterruptInFlightStageParams,
        _payload: InterruptInFlightStagePayload,
    ) -> InterruptInFlightStageFuture<'a> {
        Box::pin(ready(Ok(InFlightInterruptionStaged {
            enabled: params.enabled,
        })))
    }
}

struct NoOpFaultInjectorFactory {
    inner: SeedHostSubstituteHarness,
}

impl ISeedHostPortContractSubjectFactory for NoOpFaultInjectorFactory {
    fn read_subject_declaration(
        &self,
        params: ReadPortSubjectDeclarationParams,
        payload: ReadPortSubjectDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.inner.read_subject_declaration(params, payload)
    }

    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareSeedHostContractSubjectParams,
        payload: PrepareSeedHostContractSubjectPayload,
    ) -> PrepareSeedHostContractSubjectFuture<'a> {
        let fut = self.inner.prepare_port_contract_subject(params, payload);
        Box::pin(async move {
            let mut prepared: PreparedSeedHostContractSubject = fut.await?;
            prepared.fault_injector = Some(Arc::new(NoOpFaultInjector));
            Ok(prepared)
        })
    }

    fn materialize_subject_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        self.inner
            .materialize_subject_merkle_fixture(params, payload)
    }
}

/// Covers: SW-04@v3, SW-05@v3, BRANCH-PORT-CONTRACT-INVALID-RUNNER-PARAMS, BRANCH-PORT-CONTRACT-BASELINE-CALL-VIOLATION, BRANCH-PORT-CONTRACT-SUBJECT-CLOCK-OR-FAULT-FAILURE, BRANCH-PORT-CONTRACT-PROTOCOL-OR-RECONCILIATION-VIOLATION
/// Contract: run_seed_host_port_contract rejects invalid runner params, enforces MissingFaultInjectorInDeterministicCheck, surfaces BaselineContract failures unchanged, and classifies missing expected custody-challenge refusals as ExpectedRefusalMissing.
/// Arrange: valid SeedHostSubstituteHarness runner deps plus NoFaultInjectorFactory, FailingPrepareFactory, and NoOpFaultInjectorFactory subject factories.
/// Act: poll run_seed_host_port_contract over empty entry_modes, 0 proptest_cases, 0 initial_unix_millis, missing fault injector, failing subject preparation, and non-refusing challenge-fault subjects, plus mock_run_seed_host_port_contract.
/// Assert: each invalid input or contract violation equals its exact expected SeedHostPortContractError and mock_run_seed_host_port_contract returns verified_check_count == 7.
#[test]
fn port_contract_runner_refuses_invalid_params_and_missing_fault_injector() {
    // Arrange
    let harness = build_seed_host_substitute_harness(Default::default());
    let deps = build_seed_host_port_contract_runner_deps(
        Arc::new(harness.clone()),
        SeedHostPortContractRunnerDepsOverrides,
    );
    let payload =
        build_seed_host_port_contract_payload(SeedHostPortContractPayloadOverrides::default());
    let single_mode_params =
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            entry_modes: Some(BTreeSet::from([SeedHostContractEntryMode::DirectPort])),
            proptest_cases: Some(1),
            ..Default::default()
        });
    let no_fi_deps = build_seed_host_port_contract_runner_deps(
        Arc::new(NoFaultInjectorFactory {
            inner: harness.clone(),
        }),
        SeedHostPortContractRunnerDepsOverrides,
    );
    let default_decl = build_seed_host_declaration(Default::default());
    let expected_prep_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::UnselectedIdentifier {
            identifier: default_decl.member_id(),
            attribute_member_id: true,
            unconsumed_single_use_ticket: None,
        },
    });
    let fail_prep_deps = build_seed_host_port_contract_runner_deps(
        Arc::new(FailingPrepareFactory {
            declaration: default_decl,
        }),
        SeedHostPortContractRunnerDepsOverrides,
    );
    let noop_fault_deps = build_seed_host_port_contract_runner_deps(
        Arc::new(NoOpFaultInjectorFactory { inner: harness }),
        SeedHostPortContractRunnerDepsOverrides,
    );

    // Act
    let empty_modes_res = block_on_ready(run_seed_host_port_contract(
        &deps,
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            entry_modes: Some(BTreeSet::new()),
            ..Default::default()
        }),
        payload.clone(),
    ));
    let zero_cases_res = block_on_ready(run_seed_host_port_contract(
        &deps,
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            proptest_cases: Some(0),
            ..Default::default()
        }),
        payload.clone(),
    ));
    let zero_ts_res = block_on_ready(run_seed_host_port_contract(
        &deps,
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        }),
        payload.clone(),
    ));
    let no_fi_res = block_on_ready(run_seed_host_port_contract(
        &no_fi_deps,
        single_mode_params.clone(),
        payload.clone(),
    ));
    let fail_prep_res = block_on_ready(run_seed_host_port_contract(
        &fail_prep_deps,
        single_mode_params.clone(),
        payload.clone(),
    ));
    let protocol_violation_res = block_on_ready(run_seed_host_port_contract(
        &noop_fault_deps,
        single_mode_params.clone(),
        payload.clone(),
    ));
    let mocked = block_on_ready(mock_run_seed_host_port_contract(
        &deps,
        single_mode_params,
        payload,
    ))
    .expect("mock runner returns Ok");

    // Assert
    assert_eq!(
        empty_modes_res,
        Err(SeedHostPortContractError::EmptyEntryModes)
    );
    assert_eq!(
        zero_cases_res,
        Err(SeedHostPortContractError::ZeroProptestCases)
    );
    assert_eq!(
        zero_ts_res,
        Err(SeedHostPortContractError::ZeroInitialTimestamp)
    );
    assert_eq!(
        no_fi_res,
        Err(
            SeedHostPortContractError::MissingFaultInjectorInDeterministicCheck {
                check: SeedHostPortContractCheck::OptionC1StreamingMerkleCustodyChallenges,
            }
        )
    );
    assert_eq!(
        fail_prep_res,
        Err(SeedHostPortContractError::BaselineContract(
            SeedHostContractError::HarnessSetup {
                detail: expected_prep_err.to_string(),
            }
        ))
    );
    assert_eq!(
        protocol_violation_res,
        Err(SeedHostPortContractError::ExpectedRefusalMissing {
            check: SeedHostPortContractCheck::OptionC1StreamingMerkleCustodyChallenges,
            operation: SeedHostOperationKind::ChallengeCustody,
        })
    );
    assert_eq!(mocked.verified_check_count, 7);
} // port_contract_runner_refuses_invalid_params_and_missing_fault_injector

/// Covers: SW-04@v3, SW-05@v3, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: run_seed_host_port_contract passes all seven checks on Owned and Rqbit substitutes under DeterministicPackageCheck and skips fault-injection substeps cleanly under LiveServiceVerification when fault_injector is None.
/// Arrange: Owned and Rqbit SeedHostSubstituteHarness instances plus a NoFaultInjectorFactory configured under LiveServiceVerification.
/// Act: execute run_seed_host_port_contract across Owned DeterministicPackageCheck, Rqbit DeterministicPackageCheck, and Owned LiveServiceVerification.
/// Assert: each report returns verified_check_count == 7, verified_case_count >= 7, and its exact member_id and profile.
#[test]
fn port_contract_runner_verifies_all_seven_checks_for_owned_rqbit_and_live_profile() {
    // Arrange
    let owned_harness = build_seed_host_substitute_harness(Default::default());
    let rqbit_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        requires_delegated_custody_challenge: Some(true),
        ..Default::default()
    });
    let rqbit_harness =
        build_seed_host_substitute_harness(SeedHostSubstituteHarnessConstructorParamsOverrides {
            declaration: Some(rqbit_decl),
            ..Default::default()
        });

    let params =
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            proptest_cases: Some(1),
            ..Default::default()
        });
    let payload = build_seed_host_port_contract_payload(Default::default());

    // Act
    let owned_report = block_on_ready(run_seed_host_port_contract(
        &build_seed_host_port_contract_runner_deps(
            Arc::new(owned_harness.clone()),
            SeedHostPortContractRunnerDepsOverrides,
        ),
        params.clone(),
        payload.clone(),
    ))
    .expect("Owned port contract passes");
    let rqbit_report = block_on_ready(run_seed_host_port_contract(
        &build_seed_host_port_contract_runner_deps(
            Arc::new(rqbit_harness),
            SeedHostPortContractRunnerDepsOverrides,
        ),
        params,
        payload.clone(),
    ))
    .expect("Rqbit port contract passes");
    let live_report = block_on_ready(run_seed_host_port_contract(
        &build_seed_host_port_contract_runner_deps(
            Arc::new(NoFaultInjectorFactory {
                inner: owned_harness,
            }),
            SeedHostPortContractRunnerDepsOverrides,
        ),
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            entry_modes: Some(BTreeSet::from([SeedHostContractEntryMode::FamilyCall])),
            profile: Some(SeedHostPortContractProfile::LiveServiceVerification),
            proptest_cases: Some(1),
            ..Default::default()
        }),
        payload,
    ))
    .expect("LiveServiceVerification profile skips fault injection cleanly");

    // Assert
    assert_eq!(owned_report.member_id, SeedHostIdentifier::Owned);
    assert_eq!(owned_report.verified_check_count, 7);
    assert!(owned_report.verified_case_count >= 7);

    assert_eq!(rqbit_report.member_id, SeedHostIdentifier::Rqbit);
    assert_eq!(rqbit_report.verified_check_count, 7);
    assert!(rqbit_report.verified_case_count >= 7);

    assert_eq!(
        live_report.profile,
        SeedHostPortContractProfile::LiveServiceVerification
    );
    assert_eq!(live_report.verified_check_count, 7);
} // port_contract_runner_verifies_all_seven_checks_for_owned_rqbit_and_live_profile

/// Covers: SW-04@v3, SW-05@v3, BRANCH-HARNESS-CALL-CONTRACT-ADAPTER, BRANCH-HARNESS-PREPARE-ZERO-TIMESTAMP-REFUSED, BRANCH-HARNESS-PREPARE-PORT-CONTRACT-SUBJECT, BRANCH-CONTROLLER-CLOCK-CHALLENGE-AND-INTERRUPT-CONTROLS
/// Contract: SeedHostSubstituteHarness implements both ISeedHostContractHarness and ISeedHostPortContractSubjectFactory, refuses zero timestamps with ValueRefusal BoundaryValidation, and wires working clock and fault-injector controllers.
/// Arrange: a default SeedHostSubstituteHarness and valid plus zero-timestamp subject-preparation and controller parameters.
/// Act: read declarations and metadata, spawn a call-contract member, materialize a Merkle fixture, prepare subjects at timestamp 0 and 1_700_000_000_000, advance the subject clock, stage a challenge fault, and toggle in-flight interruption.
/// Assert: declarations and metadata align, timestamp 0 equals exact BoundaryValidation(IdempotencyPrimitive(ZeroIssueTimestamp)), and valid preparation, clock advancement, challenge-fault staging, and interruption toggling return exact expected values.
#[test]
fn harness_adapters_and_contract_controllers_prepare_and_control_subjects() {
    use super::interface::SeedHostChallengeSimulationMode;
    use super::mock::{
        AdvanceSeedHostContractClockParamsOverrides, InterruptInFlightStageParamsOverrides,
        PrepareSeedHostContractSubjectParamsOverrides, StageContractChallengeFaultParamsOverrides,
        StageContractChallengeFaultPayloadOverrides, build_advance_seed_host_contract_clock_params,
        build_advance_seed_host_contract_clock_payload, build_interrupt_in_flight_stage_params,
        build_interrupt_in_flight_stage_payload, build_prepare_seed_host_contract_subject_params,
        build_prepare_seed_host_contract_subject_payload,
        build_stage_contract_challenge_fault_params, build_stage_contract_challenge_fault_payload,
    };
    use crate::call::{
        ISeedHostContractHarness, ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload,
        SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
    };
    use crate::declaration::SeedHostObjectRole;
    use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
    use protocol_products::merkle_commitment::{
        CommitmentSchemeId, MerkleCodecKind, MerkleRootConstructorParamsOverrides,
        build_merkle_root,
    };

    // Arrange
    let harness = build_seed_host_substitute_harness(Default::default());
    let decl =
        harness.read_declaration(ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload);
    let expected_zero_err = SeedHostError::new(SeedHostErrorParams {
        operation: None,
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(decl.member_id()),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot: None,
                source: Box::new(SeedHostBoundaryError::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::ZeroIssueTimestamp,
                )),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        },
    });

    // Act
    let subject_decl = harness.read_subject_declaration(
        ReadPortSubjectDeclarationParams,
        ReadPortSubjectDeclarationPayload,
    );
    let _spawned = block_on_ready(harness.spawn_member(
        SpawnHarnessMemberParams {
            declaration: decl.clone(),
        },
        SpawnHarnessMemberPayload,
    ))
    .expect("spawn_member succeeds");
    let fix = block_on_ready(harness.materialize_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x44_u8; 4_096],
            challenge_nonce: [0x22_u8; 32],
        },
    ))
    .expect("materialize_merkle_fixture succeeds");
    let zero_err = block_on_ready(harness.prepare_port_contract_subject(
        build_prepare_seed_host_contract_subject_params(
            PrepareSeedHostContractSubjectParamsOverrides {
                declaration: Some(decl.clone()),
                initial_unix_millis: Some(0),
            },
        ),
        build_prepare_seed_host_contract_subject_payload(Default::default()),
    ))
    .expect_err("zero timestamp refused");
    let prepared = block_on_ready(harness.prepare_port_contract_subject(
        build_prepare_seed_host_contract_subject_params(
            PrepareSeedHostContractSubjectParamsOverrides {
                declaration: Some(decl.clone()),
                initial_unix_millis: Some(1_700_000_000_000),
            },
        ),
        build_prepare_seed_host_contract_subject_payload(Default::default()),
    ))
    .expect("prepare_port_contract_subject succeeds");
    let new_ts = block_on_ready(prepared.clock_controller.advance_subject_clock(
        build_advance_seed_host_contract_clock_params(
            AdvanceSeedHostContractClockParamsOverrides {
                delta_millis: Some(2_500),
            },
        ),
        build_advance_seed_host_contract_clock_payload(Default::default()),
    ))
    .expect("clock controller advances");
    let injector = prepared
        .fault_injector
        .expect("substitute provides injector");
    let staged_fault = block_on_ready(injector.stage_challenge_fault(
        build_stage_contract_challenge_fault_params(StageContractChallengeFaultParamsOverrides {
            mode: Some(SeedHostChallengeSimulationMode::MismatchedAuditRelation),
            object_role: Some(SeedHostObjectRole::Ciphertext),
        }),
        build_stage_contract_challenge_fault_payload(StageContractChallengeFaultPayloadOverrides {
            target_root: Some(build_merkle_root(
                MerkleRootConstructorParamsOverrides::default(),
            )),
        }),
    ))
    .expect("stage_challenge_fault succeeds");
    let interrupted = block_on_ready(injector.interrupt_next_in_flight_stage(
        build_interrupt_in_flight_stage_params(InterruptInFlightStageParamsOverrides {
            enabled: Some(true),
        }),
        build_interrupt_in_flight_stage_payload(Default::default()),
    ))
    .expect("interrupt_next_in_flight_stage succeeds");

    // Assert
    assert_eq!(decl, subject_decl);
    assert_eq!(
        harness.default_initial_unix_millis(),
        harness.default_initial_nonzero_unix_millis().get()
    );
    assert!(!harness.store_namespace().as_str().is_empty());
    assert!(harness.store_timing_policy().lease_duration_millis() > 0);
    assert_eq!(fix.verified_slices.len(), 1);
    assert_eq!(zero_err, expected_zero_err);
    assert_eq!(new_ts, 1_700_000_002_500);
    assert_eq!(
        staged_fault.mode,
        SeedHostChallengeSimulationMode::MismatchedAuditRelation
    );
    assert!(interrupted.enabled);
} // harness_adapters_and_contract_controllers_prepare_and_control_subjects
