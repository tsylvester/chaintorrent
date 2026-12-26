//! Unit tests for [`super::run_cas_port_contract`] preconditions, baseline delegation violations, subject/clock failure propagation, protocol check violation detection, full seven-suite pass, and [`super::mock_run_cas_port_contract`].

use std::error::Error;
use std::sync::Arc;

use idempotency_store_port::declaration::{MAX_LEASE_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::call::{CasRegisteredMember, build_cas_verified_tarball_fixture_corpus};
use crate::declaration::{CasIdentifier, CasOperationKind, build_cas_member_declaration};
use crate::error::{
    CasDisposition, CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use crate::port::{CasCallFuture, CasCallPayload, CasPortParams, ICasPort};
use crate::reconcile::CasReconcileRegisteredMember;

use super::interface::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload, AdvanceCasContractClockReturn,
    CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS, CasPortContractCheck, CasPortContractRunnerDeps,
    CasPortContractRunnerParams, CasPortContractRunnerPayload, CasPortContractSubjectScenario,
    CasPortContractViolation, CasSubstituteState, ICasPortContractClock,
    ICasPortContractSubjectFactory, PrepareCasPortContractSubjectParams,
    PrepareCasPortContractSubjectPayload, PrepareCasPortContractSubjectReturn,
    PreparedCasPortContractSubject, RunCasPortContractFn,
};
use super::mock::{
    CasPortSubstituteConstructorParamsOverrides, build_cas_port_substitute,
    build_cas_substitute_subject_factory,
};
use super::mock_contract::{
    CasPortContractRunnerDepsOverrides, CasPortContractRunnerParamsOverrides,
    CasPortContractRunnerPayloadOverrides, build_cas_port_contract_runner_deps,
    build_cas_port_contract_runner_params, build_cas_port_contract_runner_payload,
    mock_run_cas_port_contract,
};
use super::run_cas_port_contract;
use super::test::TEST_BASE_TS;

struct AlwaysFailSubjectFactory;

impl ICasPortContractSubjectFactory for AlwaysFailSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        _params: PrepareCasPortContractSubjectParams,
        _payload: PrepareCasPortContractSubjectPayload,
    ) -> PrepareCasPortContractSubjectReturn {
        Err(Box::new(CasError::from_pre_effect_refusal(
            CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::PreEffectFailure,
                operation: CasOperationKind::InspectCachePolicy,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
                unconsumed_single_use_ticket: None,
            },
        )))
    }
}

struct FailingClock;

impl ICasPortContractClock for FailingClock {
    fn advance_subject_clock(
        &self,
        _params: AdvanceCasContractClockParams,
        _payload: AdvanceCasContractClockPayload,
    ) -> AdvanceCasContractClockReturn {
        Err(Box::new(CasError::from_pre_effect_refusal(
            CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::PreEffectFailure,
                operation: CasOperationKind::InspectCachePolicy,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
                unconsumed_single_use_ticket: None,
            },
        )))
    }
}

struct FailingClockFactory;

impl ICasPortContractSubjectFactory for FailingClockFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCasPortContractSubjectParams,
        _payload: PrepareCasPortContractSubjectPayload,
    ) -> PrepareCasPortContractSubjectReturn {
        let initial_state = match params.scenario {
            CasPortContractSubjectScenario::Healthy => CasSubstituteState::Healthy,
            CasPortContractSubjectScenario::SymlinkContaminatedStaging => {
                CasSubstituteState::SymlinkEntryDetected
            }
        };
        let sub = build_cas_port_substitute(CasPortSubstituteConstructorParamsOverrides {
            initial_state: Some(initial_state),
            initial_unix_millis: Some(params.initial_unix_millis),
            lease_duration_millis: Some(params.lease_duration_millis),
            ..Default::default()
        });
        let declaration = build_cas_member_declaration(Default::default());
        Ok(PreparedCasPortContractSubject {
            call_member: CasRegisteredMember {
                declaration: declaration.clone(),
                port: Box::new(sub.clone()),
            },
            reconcile_member: CasReconcileRegisteredMember {
                declaration,
                port: Arc::new(sub),
            },
            current_unix_millis: params.initial_unix_millis,
            clock_driver: Arc::new(FailingClock),
        })
    }
}

struct HealthyEvenForSymlinkScenarioFactory;

impl ICasPortContractSubjectFactory for HealthyEvenForSymlinkScenarioFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCasPortContractSubjectParams,
        _payload: PrepareCasPortContractSubjectPayload,
    ) -> PrepareCasPortContractSubjectReturn {
        let sub = build_cas_port_substitute(CasPortSubstituteConstructorParamsOverrides {
            initial_state: Some(CasSubstituteState::Healthy),
            initial_unix_millis: Some(params.initial_unix_millis),
            lease_duration_millis: Some(params.lease_duration_millis),
            ..Default::default()
        });
        let declaration = build_cas_member_declaration(Default::default());
        Ok(PreparedCasPortContractSubject {
            call_member: CasRegisteredMember {
                declaration: declaration.clone(),
                port: Box::new(sub.clone()),
            },
            reconcile_member: CasReconcileRegisteredMember {
                declaration,
                port: Arc::new(sub.clone()),
            },
            current_unix_millis: params.initial_unix_millis,
            clock_driver: Arc::new(sub),
        })
    }
}

struct BrokenProducerPort;

impl ICasPort for BrokenProducerPort {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: params.plan_params.operation,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
            unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
        });
        Box::pin(std::future::ready(Err(err)))
    }
}

struct BrokenProducerFactory;

impl ICasPortContractSubjectFactory for BrokenProducerFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCasPortContractSubjectParams,
        _payload: PrepareCasPortContractSubjectPayload,
    ) -> PrepareCasPortContractSubjectReturn {
        let declaration = build_cas_member_declaration(Default::default());
        let sub = build_cas_port_substitute(Default::default());
        Ok(PreparedCasPortContractSubject {
            call_member: CasRegisteredMember {
                declaration: declaration.clone(),
                port: Box::new(BrokenProducerPort),
            },
            reconcile_member: CasReconcileRegisteredMember {
                declaration,
                port: Arc::new(BrokenProducerPort),
            },
            current_unix_millis: params.initial_unix_millis,
            clock_driver: Arc::new(sub),
        })
    }
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-PORT-CONTRACT-PRECONDITION-REFUSAL
/// Contract: run_cas_port_contract rejects zero seeded_cases, zero initial_unix_millis, out-of-bounds lease_duration_millis, empty fixtures, and missing accepted codec fixtures.
/// Arrange: valid CasSubstituteSubjectFactory deps and invalid runner params/payload combinations.
/// Act: invoke run_cas_port_contract for each invalid precondition.
/// Assert: each call returns the exact CasPortContractViolation precondition variant.
#[test]
fn port_contract_runner_refuses_invalid_preconditions() {
    // Arrange
    let factory = Arc::new(build_cas_substitute_subject_factory(Default::default()));
    let deps = build_cas_port_contract_runner_deps(factory, CasPortContractRunnerDepsOverrides);
    let valid_payload = build_cas_port_contract_runner_payload(Default::default());
    let field_only: Vec<_> = build_cas_verified_tarball_fixture_corpus()
        .into_iter()
        .filter(|f| f.codec_kind == MerkleCodecKind::FieldFrame)
        .collect();

    // Act
    let zero_seeded = run_cas_port_contract(
        &deps,
        build_cas_port_contract_runner_params(CasPortContractRunnerParamsOverrides {
            seeded_cases: Some(0),
            ..Default::default()
        }),
        valid_payload.clone(),
    );
    let zero_ts = run_cas_port_contract(
        &deps,
        build_cas_port_contract_runner_params(CasPortContractRunnerParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        }),
        valid_payload.clone(),
    );
    let sub_min_lease = run_cas_port_contract(
        &deps,
        build_cas_port_contract_runner_params(CasPortContractRunnerParamsOverrides {
            lease_duration_millis: Some(MIN_LEASE_DURATION_MILLIS - 1),
            ..Default::default()
        }),
        valid_payload.clone(),
    );
    let over_max_lease = run_cas_port_contract(
        &deps,
        build_cas_port_contract_runner_params(CasPortContractRunnerParamsOverrides {
            lease_duration_millis: Some(MAX_LEASE_DURATION_MILLIS + 1),
            ..Default::default()
        }),
        valid_payload,
    );
    let empty_fixtures = run_cas_port_contract(
        &deps,
        build_cas_port_contract_runner_params(Default::default()),
        build_cas_port_contract_runner_payload(CasPortContractRunnerPayloadOverrides {
            verified_tarball_fixtures: Some(Vec::new()),
            ..Default::default()
        }),
    );
    let missing_codec = run_cas_port_contract(
        &deps,
        build_cas_port_contract_runner_params(Default::default()),
        build_cas_port_contract_runner_payload(CasPortContractRunnerPayloadOverrides {
            verified_tarball_fixtures: Some(field_only),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        zero_seeded.expect_err("zero seeded cases refused"),
        CasPortContractViolation::ZeroSeededCasesConfigured
    );
    assert_eq!(
        zero_ts.expect_err("zero timestamp refused"),
        CasPortContractViolation::ZeroInitialTimestampConfigured
    );
    assert_eq!(
        sub_min_lease.expect_err("sub-min lease refused"),
        CasPortContractViolation::LeaseDurationConfiguration {
            requested_millis: MIN_LEASE_DURATION_MILLIS - 1,
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        }
    );
    assert_eq!(
        over_max_lease.expect_err("over-max lease refused"),
        CasPortContractViolation::LeaseDurationConfiguration {
            requested_millis: MAX_LEASE_DURATION_MILLIS + 1,
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        }
    );
    assert_eq!(
        empty_fixtures.expect_err("empty fixtures refused"),
        CasPortContractViolation::EmptyVerifiedTarballFixtures
    );
    assert_eq!(
        missing_codec.expect_err("missing EvmAbi codec fixture refused"),
        CasPortContractViolation::MissingAcceptedCodecFixture {
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
} // port_contract_runner_refuses_invalid_preconditions

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-PORT-CONTRACT-BASELINE-CALL-VIOLATION, BRANCH-PORT-CONTRACT-SUBJECT-CLOCK-OR-STORE-SETUP-FAILURE, BRANCH-PORT-CONTRACT-PROTOCOL-CHECK-VIOLATION
/// Contract: run_cas_port_contract surfaces SubjectPreparation, ProducerBaseline, ClockAdvancement, and ExpectedRefusalMissing violations preserving exact check attribution and underlying sources.
/// Arrange: faulty subject factories (AlwaysFailSubjectFactory, BrokenProducerFactory, FailingClockFactory, HealthyEvenForSymlinkScenarioFactory).
/// Act: run run_cas_port_contract against each faulty factory.
/// Assert: each returns the exact CasPortContractViolation variant with expected check and source preservation.
#[test]
fn port_contract_runner_surfaces_baseline_subject_clock_and_protocol_violations() {
    // Arrange
    let params = CasPortContractRunnerParams {
        seed: [0x2A; 32],
        seeded_cases: 1,
        initial_unix_millis: TEST_BASE_TS,
        lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
    };
    let payload = CasPortContractRunnerPayload {
        verified_tarball_fixtures: build_cas_verified_tarball_fixture_corpus(),
        producer_regressions: Vec::new(),
        consumer_regressions: Vec::new(),
    };

    // Act
    let prep_err = run_cas_port_contract(
        &CasPortContractRunnerDeps {
            subject_factory: Arc::new(AlwaysFailSubjectFactory),
        },
        params,
        payload.clone(),
    )
    .expect_err("subject preparation error surfaced");
    let baseline_err = run_cas_port_contract(
        &CasPortContractRunnerDeps {
            subject_factory: Arc::new(BrokenProducerFactory),
        },
        params,
        payload.clone(),
    )
    .expect_err("producer baseline error surfaced");
    let symlink_err = run_cas_port_contract(
        &CasPortContractRunnerDeps {
            subject_factory: Arc::new(HealthyEvenForSymlinkScenarioFactory),
        },
        params,
        payload.clone(),
    )
    .expect_err("missing symlink refusal caught by check 3");
    let clock_err = run_cas_port_contract(
        &CasPortContractRunnerDeps {
            subject_factory: Arc::new(FailingClockFactory),
        },
        params,
        payload,
    )
    .expect_err("clock advancement failure surfaced in check 7");

    // Assert
    assert!(matches!(
        prep_err,
        CasPortContractViolation::SubjectPreparation {
            check: CasPortContractCheck::BaselineProducerAndConsumerContracts,
            ref source,
        } if source.disposition() == CasDisposition::PreEffectFailure
    ));
    assert!(prep_err.source().is_some());
    assert!(matches!(
        baseline_err,
        CasPortContractViolation::ProducerBaseline(_)
    ));
    assert!(baseline_err.source().is_some());
    assert_eq!(
        symlink_err,
        CasPortContractViolation::ExpectedRefusalMissing {
            check: CasPortContractCheck::ZeroSymlinkRejectionAndSingleUseRecovery,
            operation: CasOperationKind::CommitArtifact,
        }
    );
    assert!(symlink_err.source().is_none());
    assert!(matches!(
        clock_err,
        CasPortContractViolation::ClockAdvancement {
            check: CasPortContractCheck::LapsedLeaseReconciliationAndCustodySettlement,
            ref source,
        } if source.disposition() == CasDisposition::PreEffectFailure
    ));
    assert!(clock_err.source().is_some());
} // port_contract_runner_surfaces_baseline_subject_clock_and_protocol_violations

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_cas_port_contract passes all seven CasPortContractCheck suites against CasSubstituteSubjectFactory and mock_run_cas_port_contract matches RunCasPortContractFn.
/// Arrange: validated CasSubstituteSubjectFactory wrapped in CasPortContractRunnerDeps, deterministic runner params (seeded_cases = 2), and full fixture corpus.
/// Act: run run_cas_port_contract and verify mock_run_cas_port_contract signature.
/// Assert: returns Ok with member_identifier == Filesystem, verified_check_count == 7, and verified_case_count >= 20.
#[test]
fn port_contract_runner_passes_all_seven_checks_against_substitute_subject_factory() {
    // Arrange
    let factory = Arc::new(build_cas_substitute_subject_factory(Default::default()));
    let deps = build_cas_port_contract_runner_deps(factory, CasPortContractRunnerDepsOverrides);
    let params = build_cas_port_contract_runner_params(CasPortContractRunnerParamsOverrides {
        seeded_cases: Some(2),
        ..Default::default()
    });
    let payload = build_cas_port_contract_runner_payload(Default::default());
    let mock_fn: RunCasPortContractFn = mock_run_cas_port_contract;

    // Act
    let report =
        run_cas_port_contract(&deps, params, payload.clone()).expect("all seven checks pass");
    let mock_report = mock_fn(&deps, params, payload).expect("mock runner returns Ok");

    // Assert
    assert_eq!(report.member_identifier, CasIdentifier::Filesystem);
    assert_eq!(report.verified_check_count, 7);
    assert!(report.verified_case_count >= 20);
    assert_eq!(mock_report.verified_check_count, 7);
} // port_contract_runner_passes_all_seven_checks_against_substitute_subject_factory
