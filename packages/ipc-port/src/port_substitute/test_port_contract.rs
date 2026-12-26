//! Unit tests covering [`super::run_ipc_port_contract`], [`super::mock_run_ipc_port_contract`], and every [`super::IpcPortContractViolation`] failure branch.

use std::sync::Arc;

use crate::call::{
    IpcContractFixturePayloadOverrides, IpcContractRunnerParamsOverrides, IpcContractViolation,
    SharedIpcPort, build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
};
use crate::declaration::{
    IpcIdentifier, IpcMemberDeclarationConstructorParamsOverrides, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism, build_ipc_member_declaration,
};
use crate::error::{
    IpcDisposition, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputsOverrides,
    PreEffectRefusalErrorParamsOverrides, build_ipc_unconsumed_inputs,
    build_pre_effect_refusal_ipc_error,
};
use crate::port::{IIpcPort, IpcCallFuture, IpcPortParams, IpcPortPayload};

use super::test::poll_ready;
use super::{
    IpcPortContractDepsOverrides, IpcPortContractReport, IpcPortContractViolation,
    IpcPortSubstitute, IpcPortSubstituteConstructorParamsOverrides, IpcSubstituteServiceState,
    RunIpcPortContractFn, build_ipc_port_contract_deps, build_ipc_port_substitute,
    mock_run_ipc_port_contract, run_ipc_port_contract,
};

struct AlwaysRefusePort {
    member_id: IpcIdentifier,
    disposition: IpcPreEffectDisposition,
    detail: IpcLiveRefusalDetail,
    drop_recovery: bool,
}

impl IIpcPort for AlwaysRefusePort {
    fn invoke<'a>(&'a self, _params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let unconsumed_inputs = if self.drop_recovery {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        } else {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(payload.input.caller_principal)),
                presence_nonce: Some(payload.input.presence_nonce),
            })
        };
        let err = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(self.disposition),
            member_id: Some(Some(self.member_id)),
            refusal_detail: Some(self.detail.clone()),
            unconsumed_inputs: Some(unconsumed_inputs),
        });
        Box::pin(async move { Err(err) })
    }
}

struct DropRecoveryOnRefusalPort {
    inner: IpcPortSubstitute,
}

impl IIpcPort for DropRecoveryOnRefusalPort {
    fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        Box::pin(async move {
            match self.inner.invoke(params, payload).await {
                Ok(output) => Ok(output),
                Err(err) => {
                    let member_id = err.member_id();
                    Err(build_pre_effect_refusal_ipc_error(
                        PreEffectRefusalErrorParamsOverrides {
                            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                            member_id: Some(member_id),
                            refusal_detail: Some(IpcLiveRefusalDetail::LiveLeaseConflict),
                            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                                IpcUnconsumedInputsOverrides::default(),
                            )),
                        },
                    ))
                }
            }
        })
    }
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-PORT-CONTRACT-ALL-OBLIGATIONS-CONFORM
/// Contract: run_ipc_port_contract conforms across every IpcIdentifier member on default IpcPortSubstitute scenarios and mock_run_ipc_port_contract matches RunIpcPortContractFn.
/// Arrange: default IpcPortContractDeps, IpcContractFixturePayload, and runner params for both UnixSocket and NamedPipe.
/// Act: run run_ipc_port_contract for each member and run mock_run_ipc_port_contract through a RunIpcPortContractFn pointer.
/// Assert: both real contract runs return Ok with non-zero producer, consumer, outer-edge refusal, and presence state transition tallies, and the function mock returns Ok.
#[test]
fn port_contract_runner_conforms_for_all_members_and_mock_matches_fn_type() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let mock_fn: RunIpcPortContractFn = mock_run_ipc_port_contract;
    let real_fn: RunIpcPortContractFn = run_ipc_port_contract;
    let mock_deps = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());

    // Act
    let reports: Vec<(IpcIdentifier, IpcPortContractReport)> = IpcIdentifier::ALL
        .into_iter()
        .map(|member_id| {
            let deps = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
            let declaration =
                build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
                    member_id: Some(member_id),
                    ..IpcMemberDeclarationConstructorParamsOverrides::default()
                });
            let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
                declaration: Some(declaration),
                sample_count_per_form: Some(2),
                ..IpcContractRunnerParamsOverrides::default()
            });
            let report = poll_ready(real_fn(&deps, params, fixture.clone()))
                .expect("port contract conforms");
            (member_id, report)
        })
        .collect();
    let mock_report = poll_ready(mock_fn(
        &mock_deps,
        build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides::default()),
        fixture,
    ))
    .expect("mock contract report");

    // Assert
    for (member_id, report) in reports {
        assert_eq!(report.member_id, member_id);
        assert!(report.producer_report.verified_combinations >= 1);
        assert!(report.producer_report.verified_samples >= 2);
        assert!(report.consumer_report.verified_accepted_cases >= 1);
        assert!(report.verified_outer_edge_refusals >= 5);
        assert_eq!(report.verified_presence_state_transitions, 3);
    }
    assert_eq!(mock_report.member_id, IpcIdentifier::UnixSocket);
} // port_contract_runner_conforms_for_all_members_and_mock_matches_fn_type

/// Covers: XA-01@v2, XA-02@v2, BRANCH-PORT-CONTRACT-MISSING-SCENARIO-OR-MEMBER
/// Contract: run_ipc_port_contract refuses missing IpcSubstituteServiceState scenarios and unregistered member bindings in deterministic ascending order.
/// Arrange: one deps map omitting DeadlineExceeded and one deps map removing UnixSocket from PreEffectTransportFault.
/// Act: invoke run_ipc_port_contract on both defective scenario maps.
/// Assert: returns MissingScenario { state: DeadlineExceeded } and UnregisteredScenarioMember { state: PreEffectTransportFault, member_id: UnixSocket }.
#[test]
fn port_contract_runner_refuses_missing_scenario_or_unregistered_member() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        sample_count_per_form: Some(1),
        ..IpcContractRunnerParamsOverrides::default()
    });
    let mut missing_state_deps =
        build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let _ = missing_state_deps
        .scenarios
        .remove(&IpcSubstituteServiceState::DeadlineExceeded);

    let mut missing_member_deps =
        build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let _ = missing_member_deps
        .scenarios
        .get_mut(&IpcSubstituteServiceState::PreEffectTransportFault)
        .expect("scenario exists")
        .members
        .remove(&IpcIdentifier::UnixSocket);

    // Act
    let err_state = poll_ready(run_ipc_port_contract(
        &missing_state_deps,
        params.clone(),
        fixture.clone(),
    ))
    .expect_err("missing state must fail");
    let err_member = poll_ready(run_ipc_port_contract(&missing_member_deps, params, fixture))
        .expect_err("missing member must fail");

    // Assert
    assert_eq!(
        err_state,
        IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::DeadlineExceeded,
        }
    );
    assert_eq!(
        err_member,
        IpcPortContractViolation::UnregisteredScenarioMember {
            state: IpcSubstituteServiceState::PreEffectTransportFault,
            member_id: IpcIdentifier::UnixSocket,
        }
    );
} // port_contract_runner_refuses_missing_scenario_or_unregistered_member

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-FAILURE
/// Contract: run_ipc_port_contract propagates ProducerContract and ConsumerContract violations when Normal fails producer or consumer checks.
/// Arrange: one run with sample_count_per_form == 0 (failing producer validation) and one run where Normal passes all valid producer calls while stripping unconsumed-input recovery on consumer refusals.
/// Act: invoke run_ipc_port_contract on both defective setups.
/// Assert: first returns ProducerContract(ZeroSampleCount) and second returns ConsumerContract(MissingRecoveredControlPrincipal { member_id: UnixSocket }).
#[test]
fn port_contract_runner_propagates_producer_and_consumer_violations() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let deps_zero = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let params_zero = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        sample_count_per_form: Some(0),
        ..IpcContractRunnerParamsOverrides::default()
    });

    let mut deps_broken_consumer =
        build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let broken_consumer: SharedIpcPort = Arc::new(DropRecoveryOnRefusalPort {
        inner: build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default()),
    });
    let _ = deps_broken_consumer
        .scenarios
        .get_mut(&IpcSubstituteServiceState::Normal)
        .expect("normal exists")
        .members
        .insert(IpcIdentifier::UnixSocket, broken_consumer);
    let params_one = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        sample_count_per_form: Some(1),
        ..IpcContractRunnerParamsOverrides::default()
    });

    // Act
    let err_producer = poll_ready(run_ipc_port_contract(
        &deps_zero,
        params_zero,
        fixture.clone(),
    ))
    .expect_err("zero sample count fails");
    let err_consumer = poll_ready(run_ipc_port_contract(
        &deps_broken_consumer,
        params_one,
        fixture,
    ))
    .expect_err("broken consumer recovery fails");

    // Assert
    assert_eq!(
        err_producer,
        IpcPortContractViolation::ProducerContract(IpcContractViolation::ZeroSampleCount)
    );
    assert_eq!(
        err_consumer,
        IpcPortContractViolation::ConsumerContract(
            IpcContractViolation::MissingRecoveredControlPrincipal {
                member_id: IpcIdentifier::UnixSocket,
            }
        )
    );
} // port_contract_runner_propagates_producer_and_consumer_violations

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-PORT-CONTRACT-OUTER-EDGE-OR-FAULT-VIOLATION
/// Contract: run_ipc_port_contract rejects outer-edge scenarios that erroneously succeed, misclassify IpcDisposition, return wrong cause, or drop unconsumed input recovery.
/// Arrange: four scenario maps corrupting InboundQueueSaturated (Normal port), DeadlineExceeded (wrong disposition), PreEffectTransportFault (refusal detail instead of MemberSource), and PeerCredentialsRejected (dropped unconsumed inputs).
/// Act: invoke run_ipc_port_contract on each corrupted scenario map.
/// Assert: each returns the exact UnexpectedScenarioSuccess, ScenarioDispositionMismatch, ScenarioErrorCauseMismatch, or ScenarioInputRecoveryMismatch violation.
#[test]
fn port_contract_runner_detects_outer_edge_and_fault_violations() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        sample_count_per_form: Some(1),
        ..IpcContractRunnerParamsOverrides::default()
    });

    // 1. UnexpectedScenarioSuccess on InboundQueueSaturated (wired to Normal substitute)
    let mut deps_unexpected_ok =
        build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let normal_port: SharedIpcPort = Arc::new(build_ipc_port_substitute(
        IpcPortSubstituteConstructorParamsOverrides::default(),
    ));
    let _ = deps_unexpected_ok
        .scenarios
        .get_mut(&IpcSubstituteServiceState::InboundQueueSaturated)
        .expect("queue scenario")
        .members
        .insert(IpcIdentifier::UnixSocket, normal_port);

    // 2. ScenarioDispositionMismatch on DeadlineExceeded (returns ValueRefusal instead of PreEffectFailure)
    let mut deps_bad_disp = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let _ = deps_bad_disp
        .scenarios
        .get_mut(&IpcSubstituteServiceState::DeadlineExceeded)
        .expect("deadline scenario")
        .members
        .insert(
            IpcIdentifier::UnixSocket,
            Arc::new(AlwaysRefusePort {
                member_id: IpcIdentifier::UnixSocket,
                disposition: IpcPreEffectDisposition::ValueRefusal,
                detail: IpcLiveRefusalDetail::DeadlineExceeded {
                    deadline_millis: 5_000,
                },
                drop_recovery: false,
            }),
        );

    // 3. ScenarioErrorCauseMismatch on PreEffectTransportFault (returns RefusalDetail instead of MemberSource)
    let mut deps_bad_cause = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let _ = deps_bad_cause
        .scenarios
        .get_mut(&IpcSubstituteServiceState::PreEffectTransportFault)
        .expect("pre-effect fault scenario")
        .members
        .insert(
            IpcIdentifier::UnixSocket,
            Arc::new(AlwaysRefusePort {
                member_id: IpcIdentifier::UnixSocket,
                disposition: IpcPreEffectDisposition::PreEffectFailure,
                detail: IpcLiveRefusalDetail::DeadlineExceeded {
                    deadline_millis: 5_000,
                },
                drop_recovery: false,
            }),
        );

    // 4. ScenarioInputRecoveryMismatch on PeerCredentialsRejected (drops unconsumed inputs)
    let mut deps_bad_recovery =
        build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let _ = deps_bad_recovery
        .scenarios
        .get_mut(&IpcSubstituteServiceState::PeerCredentialsRejected)
        .expect("peer creds scenario")
        .members
        .insert(
            IpcIdentifier::UnixSocket,
            Arc::new(AlwaysRefusePort {
                member_id: IpcIdentifier::UnixSocket,
                disposition: IpcPreEffectDisposition::ValueRefusal,
                detail: IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                    mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                },
                drop_recovery: true,
            }),
        );

    // Act
    let e1 = poll_ready(run_ipc_port_contract(
        &deps_unexpected_ok,
        params.clone(),
        fixture.clone(),
    ))
    .expect_err("unexpected success");
    let e2 = poll_ready(run_ipc_port_contract(
        &deps_bad_disp,
        params.clone(),
        fixture.clone(),
    ))
    .expect_err("bad disposition");
    let e3 = poll_ready(run_ipc_port_contract(
        &deps_bad_cause,
        params.clone(),
        fixture.clone(),
    ))
    .expect_err("bad cause");
    let e4 = poll_ready(run_ipc_port_contract(&deps_bad_recovery, params, fixture))
        .expect_err("bad recovery");

    // Assert
    assert_eq!(
        e1,
        IpcPortContractViolation::UnexpectedScenarioSuccess {
            state: IpcSubstituteServiceState::InboundQueueSaturated,
            operation: IpcOperationIdentifier::PackageResolve,
        }
    );
    assert_eq!(
        e2,
        IpcPortContractViolation::ScenarioDispositionMismatch {
            state: IpcSubstituteServiceState::DeadlineExceeded,
            expected: IpcDisposition::PreEffectFailure,
            actual: IpcDisposition::ValueRefusal,
        }
    );
    assert_eq!(
        e3,
        IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::PreEffectTransportFault,
            member_id: IpcIdentifier::UnixSocket,
        }
    );
    assert_eq!(
        e4,
        IpcPortContractViolation::ScenarioInputRecoveryMismatch {
            state: IpcSubstituteServiceState::PeerCredentialsRejected,
            member_id: IpcIdentifier::UnixSocket,
        }
    );
} // port_contract_runner_detects_outer_edge_and_fault_violations

/// Covers: XA-02@v2, XA-09@v2, BRANCH-PORT-CONTRACT-PRESENCE-STATE-TRANSITION-VIOLATION
/// Contract: run_ipc_port_contract rejects PresencePromptRejected handlers that erroneously succeed or drop recovered SingleUsePresenceNonce custody.
/// Arrange: two scenario maps replacing PresencePromptRejected with a Normal substitute (erroneous success) and with an AlwaysRefusePort dropping recovered inputs.
/// Act: invoke run_ipc_port_contract on both scenario maps.
/// Assert: first returns UnexpectedScenarioSuccess { state: PresencePromptRejected, .. } and second returns ScenarioInputRecoveryMismatch { state: PresencePromptRejected, .. }.
#[test]
fn port_contract_runner_detects_presence_state_transition_violations() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        sample_count_per_form: Some(1),
        ..IpcContractRunnerParamsOverrides::default()
    });

    let mut deps_ok_prompt = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let _ = deps_ok_prompt
        .scenarios
        .get_mut(&IpcSubstituteServiceState::PresencePromptRejected)
        .expect("prompt scenario")
        .members
        .insert(
            IpcIdentifier::UnixSocket,
            Arc::new(build_ipc_port_substitute(
                IpcPortSubstituteConstructorParamsOverrides::default(),
            )),
        );

    let mut deps_drop_nonce = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
    let _ = deps_drop_nonce
        .scenarios
        .get_mut(&IpcSubstituteServiceState::PresencePromptRejected)
        .expect("prompt scenario")
        .members
        .insert(
            IpcIdentifier::UnixSocket,
            Arc::new(AlwaysRefusePort {
                member_id: IpcIdentifier::UnixSocket,
                disposition: IpcPreEffectDisposition::ValueRefusal,
                detail: IpcLiveRefusalDetail::PresenceConfirmationRejected {
                    operation: IpcOperationIdentifier::SettingsSetPresenceRequired,
                    surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                },
                drop_recovery: true,
            }),
        );

    // Act
    let e_ok = poll_ready(run_ipc_port_contract(
        &deps_ok_prompt,
        params.clone(),
        fixture.clone(),
    ))
    .expect_err("prompt rejected must not succeed");
    let e_drop = poll_ready(run_ipc_port_contract(&deps_drop_nonce, params, fixture))
        .expect_err("dropped nonce must fail");

    // Assert
    assert_eq!(
        e_ok,
        IpcPortContractViolation::UnexpectedScenarioSuccess {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            operation: IpcOperationIdentifier::SettingsSetPresenceRequired,
        }
    );
    assert_eq!(
        e_drop,
        IpcPortContractViolation::ScenarioInputRecoveryMismatch {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            member_id: IpcIdentifier::UnixSocket,
        }
    );
} // port_contract_runner_detects_presence_state_transition_violations
