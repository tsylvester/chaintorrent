//! Unit tests covering [`super::run_firewall_port_contract`] configuration validation, baseline failure propagation, subject/clock failure propagation, stateful check failure diagnostics, full six-check passage, and [`super::mock_run_firewall_port_contract`].

use std::error::Error;
use std::future::ready;
use std::sync::Arc;

use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, IIdempotencyStorePortContractClock,
};

use crate::call::{
    FirewallRegisteredMember, FirewallRegisteredMemberParams,
    MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
};
use crate::declaration::{FirewallIdentifier, FirewallMemberDeclaration};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams,
};
use crate::port::{FirewallPortFuture, FirewallPortParams, FirewallPortPayload, IFirewallPort};

use super::super::{
    FirewallClockFailureDetail, FirewallPortContractCheck, FirewallPortContractDeps,
    FirewallPortContractError, FirewallPortContractParams, FirewallPortContractParamsOverrides,
    FirewallPortContractPayload, FirewallSubjectFailureDetail, FirewallSubstituteState,
    FirewallSubstituteSubjectFactory, FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
    IFirewallPortContractSubjectFactory, PrepareFirewallContractSubjectFuture,
    PrepareFirewallContractSubjectParams, PrepareFirewallContractSubjectPayload,
    RunFirewallPortContractFn, build_firewall_port_contract_params,
    build_firewall_substitute_subject_factory, mock_run_firewall_port_contract,
    run_firewall_port_contract,
};
use super::test_harness::block_on_ready;

struct AlwaysRefusePort;

impl IFirewallPort for AlwaysRefusePort {
    fn invoke<'a>(
        &'a self,
        _params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
            FirewallPreEffectRefusalParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
                unconsumed_presence_nonce: payload.envelope.into_unconsumed_presence_nonce(),
            },
        ))))
    }
}

struct FailingSubjectFactory;

impl IFirewallPortContractSubjectFactory for FailingSubjectFactory {
    fn prepare_firewall_contract_subject<'a>(
        &'a self,
        _params: PrepareFirewallContractSubjectParams,
        _payload: PrepareFirewallContractSubjectPayload,
    ) -> PrepareFirewallContractSubjectFuture<'a> {
        Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
            FirewallPreEffectRefusalParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
                unconsumed_presence_nonce: None,
            },
        ))))
    }
}

struct FailingClockDriver;

impl IIdempotencyStorePortContractClock for FailingClockDriver {
    fn advance_subject_clock(
        &self,
        _params: AdvancePortContractClockParams,
        _payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        Err(IdempotencyStoreError::from_pre_custody_refusal(
            PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier:
                        idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            },
        ))
    }
}

struct FaultyProducerFactory {
    inner: FirewallSubstituteSubjectFactory,
}

impl IFirewallPortContractSubjectFactory for FaultyProducerFactory {
    fn prepare_firewall_contract_subject<'a>(
        &'a self,
        params: PrepareFirewallContractSubjectParams,
        payload: PrepareFirewallContractSubjectPayload,
    ) -> PrepareFirewallContractSubjectFuture<'a> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut prepared = inner
                .prepare_firewall_contract_subject(params, payload)
                .await?;
            let decl: FirewallMemberDeclaration = prepared.registered_member.declaration().clone();
            prepared.registered_member =
                FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
                    declaration: decl,
                    port: Arc::new(AlwaysRefusePort),
                });
            Ok(prepared)
        })
    }
}

struct FailingClockSubjectFactory {
    inner: FirewallSubstituteSubjectFactory,
}

impl IFirewallPortContractSubjectFactory for FailingClockSubjectFactory {
    fn prepare_firewall_contract_subject<'a>(
        &'a self,
        params: PrepareFirewallContractSubjectParams,
        payload: PrepareFirewallContractSubjectPayload,
    ) -> PrepareFirewallContractSubjectFuture<'a> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut prepared = inner
                .prepare_firewall_contract_subject(params, payload)
                .await?;
            prepared.clock_driver = Arc::new(FailingClockDriver);
            Ok(prepared)
        })
    }
}

struct HealthyInsteadOfPrivilegeFactory {
    inner: FirewallSubstituteSubjectFactory,
}

impl IFirewallPortContractSubjectFactory for HealthyInsteadOfPrivilegeFactory {
    fn prepare_firewall_contract_subject<'a>(
        &'a self,
        params: PrepareFirewallContractSubjectParams,
        payload: PrepareFirewallContractSubjectPayload,
    ) -> PrepareFirewallContractSubjectFuture<'a> {
        let inner = self.inner.clone();
        let overridden_state = match params.initial_state {
            FirewallSubstituteState::PrivilegeRefused => FirewallSubstituteState::Healthy,
            other @ (FirewallSubstituteState::Healthy
            | FirewallSubstituteState::PortMappingGatewayUnavailable
            | FirewallSubstituteState::InteractiveConsentDeclined
            | FirewallSubstituteState::FirewallDaemonUnavailable
            | FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation
            | FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement
            | FirewallSubstituteState::PostEffectRollbackFailed) => other,
        };
        Box::pin(async move {
            inner
                .prepare_firewall_contract_subject(
                    PrepareFirewallContractSubjectParams {
                        initial_state: overridden_state,
                        initial_unix_millis: params.initial_unix_millis,
                    },
                    payload,
                )
                .await
        })
    }
}

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-PORT-CONTRACT-INVALID-CONFIG, BRANCH-PORT-CONTRACT-BASELINE-FAILURE, BRANCH-PORT-CONTRACT-SUBJECT-OR-CLOCK-FAILURE, BRANCH-PORT-CONTRACT-STATEFUL-CHECK-FAILED
/// Contract: run_firewall_port_contract rejects out-of-bounds sample counts and zero timestamps, preserves baseline producer/consumer errors, surfaces subject/clock failures, and halts with CheckFailed on stateful invariant violations.
/// Arrange: valid factory plus failing subject, failing clock, always-refuse producer, and healthy-over-privilege factories.
/// Act: invoke run_firewall_port_contract across each error configuration and faulty factory.
/// Assert: each run returns its exact FirewallPortContractError variant attributed to the expected FirewallPortContractCheck.
#[test]
fn port_contract_runner_reports_config_baseline_subject_clock_and_stateful_failures() {
    // Arrange
    let base_factory = build_firewall_substitute_subject_factory(Default::default());
    let valid_deps = FirewallPortContractDeps {
        subject_factory: Arc::new(base_factory.clone()),
    };
    let valid_params = build_firewall_port_contract_params(FirewallPortContractParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let empty_payload = FirewallPortContractPayload {
        producer_regressions: Vec::new(),
        consumer_regressions: Vec::new(),
    };

    // Act
    let zero_samples_err = block_on_ready(run_firewall_port_contract(
        &valid_deps,
        FirewallPortContractParams {
            samples_per_form: 0,
            ..valid_params
        },
        empty_payload.clone(),
    ))
    .expect_err("zero samples refused");
    let too_many_samples_err = block_on_ready(run_firewall_port_contract(
        &valid_deps,
        FirewallPortContractParams {
            samples_per_form: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM.saturating_add(1),
            ..valid_params
        },
        empty_payload.clone(),
    ))
    .expect_err("excessive samples refused");
    let zero_ts_err = block_on_ready(run_firewall_port_contract(
        &valid_deps,
        FirewallPortContractParams {
            initial_unix_millis: 0,
            ..valid_params
        },
        empty_payload.clone(),
    ))
    .expect_err("zero timestamp refused");
    let subject_err = block_on_ready(run_firewall_port_contract(
        &FirewallPortContractDeps {
            subject_factory: Arc::new(FailingSubjectFactory),
        },
        valid_params,
        empty_payload.clone(),
    ))
    .expect_err("subject failure surfaced");
    let baseline_err = block_on_ready(run_firewall_port_contract(
        &FirewallPortContractDeps {
            subject_factory: Arc::new(FaultyProducerFactory {
                inner: base_factory.clone(),
            }),
        },
        valid_params,
        empty_payload.clone(),
    ))
    .expect_err("producer baseline failure surfaced");
    let clock_err = block_on_ready(run_firewall_port_contract(
        &FirewallPortContractDeps {
            subject_factory: Arc::new(FailingClockSubjectFactory {
                inner: base_factory.clone(),
            }),
        },
        valid_params,
        empty_payload.clone(),
    ))
    .expect_err("clock failure surfaced");
    let expected_clock_delta = base_factory
        .store_plan_params()
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1);
    let stateful_err = block_on_ready(run_firewall_port_contract(
        &FirewallPortContractDeps {
            subject_factory: Arc::new(HealthyInsteadOfPrivilegeFactory {
                inner: base_factory,
            }),
        },
        valid_params,
        empty_payload,
    ))
    .expect_err("missing privilege refusal fails stateful check");

    // Assert
    assert_eq!(
        zero_samples_err,
        FirewallPortContractError::SampleCountOutOfBounds {
            actual: 0,
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(
        too_many_samples_err,
        FirewallPortContractError::SampleCountOutOfBounds {
            actual: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM.saturating_add(1),
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(zero_ts_err, FirewallPortContractError::ZeroInitialTimestamp);
    assert!(subject_err.source().is_some());
    assert_eq!(
        subject_err,
        FirewallPortContractError::SubjectPreparation(Box::new(FirewallSubjectFailureDetail {
            check: FirewallPortContractCheck::ProducerAndConsumerBaseline,
            requested_state: FirewallSubstituteState::Healthy,
            source: FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
                unconsumed_presence_nonce: None,
            }),
        }))
    );
    assert!(baseline_err.source().is_some());
    assert!(matches!(
        baseline_err,
        FirewallPortContractError::ProducerBaseline(_)
    ));
    assert!(clock_err.source().is_some());
    assert_eq!(
        clock_err,
        FirewallPortContractError::ClockAdvancement(Box::new(FirewallClockFailureDetail {
            check: FirewallPortContractCheck::MonotonicFencingKeyMismatchAndSupersededRejection,
            delta_millis: expected_clock_delta,
            source: IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier:
                        idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            }),
        }))
    );
    assert!(stateful_err.source().is_none());
    assert!(matches!(
        stateful_err,
        FirewallPortContractError::CheckFailed(detail)
            if detail.check
                == FirewallPortContractCheck::PrivilegeAndConsentRefusalSingleUseRecovery
                && !detail.diagnostic.is_empty()
    ));
} // port_contract_runner_reports_config_baseline_subject_clock_and_stateful_failures

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_firewall_port_contract passes all six FirewallPortContractCheck suites against FirewallSubstituteSubjectFactory across Windows, Macos, and Linux declarations, and mock_run_firewall_port_contract matches RunFirewallPortContractFn.
/// Arrange: FirewallSubstituteSubjectFactory instances for Linux, Windows, and Macos declarations plus default contract runner params.
/// Act: execute run_firewall_port_contract for all three FirewallIdentifier members and verify mock_run_firewall_port_contract.
/// Assert: every member reports verified_check_count == 6, positive producer/consumer/stateful counts, and matching identifier.
#[test]
fn port_contract_runner_passes_all_six_checks_across_all_firewall_platforms() {
    // Arrange
    let runner_fn: RunFirewallPortContractFn = run_firewall_port_contract;
    let mock_fn: RunFirewallPortContractFn = mock_run_firewall_port_contract;
    let params = build_firewall_port_contract_params(FirewallPortContractParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let payload = FirewallPortContractPayload {
        producer_regressions: Vec::new(),
        consumer_regressions: Vec::new(),
    };

    // Act
    let mut reports = Vec::new();
    for identifier in FirewallIdentifier::ALL {
        let decl = crate::declaration::build_firewall_member_declaration(
            crate::declaration::FirewallMemberDeclarationConstructorParamsOverrides {
                identifier: Some(identifier),
                ..Default::default()
            },
        );
        let factory = build_firewall_substitute_subject_factory(
            FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
                declaration: Some(decl),
                ..Default::default()
            },
        );
        let deps = FirewallPortContractDeps {
            subject_factory: Arc::new(factory),
        };
        let report = block_on_ready(runner_fn(&deps, params, payload.clone()))
            .expect("full port contract passes for substitute");
        reports.push((identifier, report));
    }
    let mock_deps = FirewallPortContractDeps {
        subject_factory: Arc::new(build_firewall_substitute_subject_factory(Default::default())),
    };
    let mock_report = block_on_ready(mock_fn(&mock_deps, params, payload))
        .expect("mock runner returns valid report");

    // Assert
    for (identifier, report) in reports {
        assert_eq!(report.identifier, identifier);
        assert_eq!(report.verified_check_count, 6);
        assert!(report.verified_producer_invocations > 0);
        assert!(report.verified_consumer_cases > 0);
        assert!(report.verified_stateful_transitions > 0);
    }
    assert_eq!(mock_report.verified_check_count, 6);
} // port_contract_runner_passes_all_six_checks_across_all_firewall_platforms
