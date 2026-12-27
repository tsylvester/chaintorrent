//! Async unit tests for [`super::execute_base_json_rpc`] pre-IO validation, clock start/freshness bounds, and TLS refusal paths driven by [`clock_port::port_substitute::ClockPortSubstitute`] and [`super::ScriptedBaseRpcWireExchange`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteFault,
    ClockSubstituteServiceState, build_clock_port_substitute,
};

use crate::error::{BaseChainErrorDetail, BaseRpcTransportReason, BaseTlsRefusalReason};
use crate::settings::{
    BaseChainAdapterSettingsOverrides, BaseEndpointRole,
    BaseRetryAndDeadlineSettingsConstructorParamsOverrides, build_base_chain_adapter_settings,
    build_base_retry_and_deadline_settings,
};

use super::{
    BaseRpcTransportConfigOverrides, BaseRpcTransportDepsOverrides,
    BaseRpcTransportParamsOverrides, BaseRpcTransportPayloadOverrides, BaseRpcWireFault,
    BaseRpcWireResponseOverrides, BaseTlsNegotiationVerdict, MAX_RPC_RESPONSE_BYTES,
    ScriptedBaseRpcWireExchange, build_base_rpc_transport_config, build_base_rpc_transport_deps,
    build_base_rpc_transport_params, build_base_rpc_transport_payload,
    build_base_rpc_wire_response, execute_base_json_rpc,
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(future)
}

// Covers: XA-01@v2, BRANCH-EXEC-INVALID-ENDPOINT-OR-RESPONSE-CEILING
// Contract: execute_base_json_rpc fails closed before any clock read or wire call when max_response_bytes is invalid or endpoint_index is out of bounds.
// Arrange: operational clock, scripted wire exchange, and transport params with zero max_response_bytes, over-max ceiling, and out-of-bounds endpoint_index.
// Act: await execute_base_json_rpc for each invalid parameter set.
// Assert: returns ResponsePayloadOversized or ConnectionRefused with attempts_made == 0 and zero clock or wire invocations.
#[test]
fn execute_refuses_invalid_ceiling_or_endpoint_before_io() {
    block_on(async {
        // Arrange
        let config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default());
        let mut forms = BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(config.freshness_window_bounds()),
        ]);
        if let Some(retry_bounds) = config.retry_backoff_bounds() {
            forms.insert(ClockRequestForm::RetryBackoffWait(retry_bounds));
        }
        let declaration = build_clock_declaration(ClockDeclarationOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            accepted_request_forms: Some(forms),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
        let clock = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::Operational),
            auto_step_millis: Some(0_u64),
            ..Default::default()
        });
        let member = build_wired_clock_member(
            Box::new(clock.clone()),
            WiredClockMemberOverrides {
                declaration: Some(declaration),
            },
        );
        let clock_deps = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member)]),
            CallClockDepsOverrides::default(),
        );
        let wire = ScriptedBaseRpcWireExchange::new(vec![Ok(build_base_rpc_wire_response(
            BaseRpcWireResponseOverrides::default(),
        ))]);
        let deps = build_base_rpc_transport_deps(
            clock_deps,
            Box::new(wire.clone()),
            BaseRpcTransportDepsOverrides::default(),
        );
        let invalid_cases = [
            (
                "zero_max_response_bytes",
                "BRANCH-EXEC-INVALID-ENDPOINT-OR-RESPONSE-CEILING",
                build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                    config: Some(config.clone()),
                    max_response_bytes: Some(0_usize),
                    ..Default::default()
                }),
                BaseRpcTransportReason::ResponsePayloadOversized,
            ),
            (
                "over_max_response_bytes",
                "BRANCH-EXEC-INVALID-ENDPOINT-OR-RESPONSE-CEILING",
                build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                    config: Some(config.clone()),
                    max_response_bytes: Some(MAX_RPC_RESPONSE_BYTES.saturating_add(1)),
                    ..Default::default()
                }),
                BaseRpcTransportReason::ResponsePayloadOversized,
            ),
            (
                "endpoint_index_out_of_bounds",
                "BRANCH-EXEC-INVALID-ENDPOINT-OR-RESPONSE-CEILING",
                build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                    config: Some(config),
                    endpoint_index: Some(99_usize),
                    ..Default::default()
                }),
                BaseRpcTransportReason::ConnectionRefused,
            ),
        ];

        // Act
        for (case_name, branch_tag, params, expected_reason) in invalid_cases {
            let outcome = execute_base_json_rpc(
                &deps,
                params,
                build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
            )
            .await;

            // Assert
            assert_eq!(
                outcome,
                Err(Box::new(BaseChainErrorDetail::RpcTransport {
                    endpoint_role: BaseEndpointRole::QuorumRpc,
                    reason: expected_reason,
                    attempts_made: 0_u8,
                    http_status_code: None,
                    json_rpc_code: None,
                })),
                "case {case_name} ({branch_tag}): expected pre-IO refusal"
            );
            assert_eq!(
                clock.snapshot().invocation_count,
                0_u64,
                "case {case_name} ({branch_tag}): expected zero clock invocations"
            );
            assert!(
                wire.recorded_calls().is_empty(),
                "case {case_name} ({branch_tag}): expected zero wire calls"
            );
        }
    });
}

// Covers: XA-06@v3, BRANCH-EXEC-CLOCK-START-READ-ERROR
// Contract: execute_base_json_rpc propagates initial WallClockSample ClockError unchanged without issuing any wire call.
// Arrange: ClockPortSubstitute latched to SourceUnavailable and a scripted wire exchange.
// Act: await execute_base_json_rpc.
// Assert: returns Err(BaseChainErrorDetail::Clock { operation: WallClockSample, .. }) with zero wire calls.
#[test]
fn execute_propagates_start_clock_read_error() {
    block_on(async {
        // Arrange
        let config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default());
        let mut forms = BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(config.freshness_window_bounds()),
        ]);
        if let Some(retry_bounds) = config.retry_backoff_bounds() {
            forms.insert(ClockRequestForm::RetryBackoffWait(retry_bounds));
        }
        let declaration = build_clock_declaration(ClockDeclarationOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            accepted_request_forms: Some(forms),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
        let clock = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::SourceUnavailable,
            )),
            auto_step_millis: Some(0_u64),
            ..Default::default()
        });
        let member = build_wired_clock_member(
            Box::new(clock),
            WiredClockMemberOverrides {
                declaration: Some(declaration),
            },
        );
        let clock_deps = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member)]),
            CallClockDepsOverrides::default(),
        );
        let wire = ScriptedBaseRpcWireExchange::new(vec![Ok(build_base_rpc_wire_response(
            BaseRpcWireResponseOverrides::default(),
        ))]);
        let deps = build_base_rpc_transport_deps(
            clock_deps,
            Box::new(wire.clone()),
            BaseRpcTransportDepsOverrides::default(),
        );

        // Act
        let outcome = execute_base_json_rpc(
            &deps,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;

        // Assert
        assert!(matches!(
            outcome.err().as_deref(),
            Some(BaseChainErrorDetail::Clock {
                operation: ClockOperationKind::WallClockSample,
                ..
            })
        ));
        assert!(wire.recorded_calls().is_empty());
    });
}

// Covers: XA-06@v3, BRANCH-EXEC-CALL-DEADLINE-EXPIRED-OR-CLOCK-REGRESSION
// Contract: execute_base_json_rpc fails closed with CallDeadlineExpired when FreshnessWindowCheck reports StalePastWindow, and propagates ClockError on FreshnessWindowCheck failure.
// Arrange: transport config with 100 ms deadline and clock auto-stepping 200 ms per sample (plus a second case faulting on the FreshnessWindowCheck read).
// Act: await execute_base_json_rpc in both scenarios.
// Assert: stale response returns CallDeadlineExpired; faulted freshness read returns Clock { operation: FreshnessWindowCheck, .. }.
#[test]
fn execute_enforces_freshness_deadline_and_propagates_freshness_clock_error() {
    block_on(async {
        // Arrange
        let settings = build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides {
            retry_and_deadline: Some(build_base_retry_and_deadline_settings(
                BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(100_u64),
                    max_retry_attempts: Some(0_u8),
                    retry_base_backoff_millis: Some(25_u64),
                    retry_max_backoff_millis: Some(50_u64),
                },
            )),
            ..Default::default()
        });
        let config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides {
            settings: Some(settings),
        });
        let forms = BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(config.freshness_window_bounds()),
        ]);
        let declaration = build_clock_declaration(ClockDeclarationOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            accepted_request_forms: Some(forms),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
        let clock_stale =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                initial_service_state: Some(ClockSubstituteServiceState::Operational),
                auto_step_millis: Some(200_u64),
                ..Default::default()
            });
        let member_stale = build_wired_clock_member(
            Box::new(clock_stale),
            WiredClockMemberOverrides {
                declaration: Some(declaration.clone()),
            },
        );
        let clock_deps_stale = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member_stale)]),
            CallClockDepsOverrides::default(),
        );
        let wire_stale = ScriptedBaseRpcWireExchange::new(vec![Ok(build_base_rpc_wire_response(
            BaseRpcWireResponseOverrides::default(),
        ))]);
        let deps_stale = build_base_rpc_transport_deps(
            clock_deps_stale,
            Box::new(wire_stale),
            BaseRpcTransportDepsOverrides::default(),
        );

        let clock_fault =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                initial_service_state: Some(ClockSubstituteServiceState::Operational),
                auto_step_millis: Some(0_u64),
                ..Default::default()
            });
        let member_fault = build_wired_clock_member(
            Box::new(clock_fault),
            WiredClockMemberOverrides {
                declaration: Some(declaration),
            },
        );
        let clock_deps_fault = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member_fault)]),
            CallClockDepsOverrides::default(),
        );
        let wire_fault = ScriptedBaseRpcWireExchange::new(vec![Ok(build_base_rpc_wire_response(
            BaseRpcWireResponseOverrides::default(),
        ))]);
        let deps_fault = build_base_rpc_transport_deps(
            clock_deps_fault,
            Box::new(wire_fault),
            BaseRpcTransportDepsOverrides::default(),
        );

        // Act
        let stale_outcome = execute_base_json_rpc(
            &deps_stale,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config.clone()),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;
        let fault_outcome = execute_base_json_rpc(
            &deps_fault,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config),
                clock_read_authority: Some(ClockAuthorityScope::WallClockReadOnly),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;

        // Assert
        assert_eq!(
            stale_outcome,
            Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseRpcTransportReason::CallDeadlineExpired,
                attempts_made: 1_u8,
                http_status_code: None,
                json_rpc_code: None,
            }))
        );
        assert!(matches!(
            fault_outcome.err().as_deref(),
            Some(BaseChainErrorDetail::Clock {
                operation: ClockOperationKind::FreshnessWindowCheck,
                ..
            })
        ));
    });
}

// Covers: XA-11@v2, BRANCH-EXEC-TLS-REFUSAL-TERMINAL
// Contract: execute_base_json_rpc aborts immediately with zero retries on TlsRefused wire fault or non-AdmittedPqHybrid response tls_verdict.
// Arrange: config with retries enabled, and two wire exchanges returning TlsRefused(RejectedZeroRtt) and Ok(response with RejectedClassicalOnlyGroup).
// Act: await execute_base_json_rpc on both.
// Assert: both fail immediately with BaseChainErrorDetail::TlsHandshake after exactly 1 wire call.
#[test]
fn execute_aborts_immediately_on_tls_refusal() {
    block_on(async {
        // Arrange
        let config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default());
        let mut forms = BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(config.freshness_window_bounds()),
        ]);
        if let Some(retry_bounds) = config.retry_backoff_bounds() {
            forms.insert(ClockRequestForm::RetryBackoffWait(retry_bounds));
        }
        let declaration = build_clock_declaration(ClockDeclarationOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            accepted_request_forms: Some(forms),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
        let clock_1 = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::Operational),
            auto_step_millis: Some(0_u64),
            ..Default::default()
        });
        let member_1 = build_wired_clock_member(
            Box::new(clock_1),
            WiredClockMemberOverrides {
                declaration: Some(declaration.clone()),
            },
        );
        let clock_deps_1 = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member_1)]),
            CallClockDepsOverrides::default(),
        );
        let wire_fault = ScriptedBaseRpcWireExchange::new(vec![Err(BaseRpcWireFault::TlsRefused(
            BaseTlsNegotiationVerdict::RejectedZeroRtt,
        ))]);
        let deps_1 = build_base_rpc_transport_deps(
            clock_deps_1,
            Box::new(wire_fault.clone()),
            BaseRpcTransportDepsOverrides::default(),
        );

        let clock_2 = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::Operational),
            auto_step_millis: Some(0_u64),
            ..Default::default()
        });
        let member_2 = build_wired_clock_member(
            Box::new(clock_2),
            WiredClockMemberOverrides {
                declaration: Some(declaration),
            },
        );
        let clock_deps_2 = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member_2)]),
            CallClockDepsOverrides::default(),
        );
        let wire_resp = ScriptedBaseRpcWireExchange::new(vec![Ok(build_base_rpc_wire_response(
            BaseRpcWireResponseOverrides {
                tls_verdict: Some(BaseTlsNegotiationVerdict::RejectedClassicalOnlyGroup),
                ..Default::default()
            },
        ))]);
        let deps_2 = build_base_rpc_transport_deps(
            clock_deps_2,
            Box::new(wire_resp.clone()),
            BaseRpcTransportDepsOverrides::default(),
        );

        // Act
        let res_1 = execute_base_json_rpc(
            &deps_1,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config.clone()),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;
        let res_2 = execute_base_json_rpc(
            &deps_2,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;

        // Assert
        assert_eq!(
            res_1,
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseTlsRefusalReason::ZeroRttEarlyDataOffered,
            }))
        );
        assert_eq!(wire_fault.recorded_calls().len(), 1_usize);
        assert_eq!(
            res_2,
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseTlsRefusalReason::ClassicalOnlyGroupNegotiated,
            }))
        );
        assert_eq!(wire_resp.recorded_calls().len(), 1_usize);
    });
}
