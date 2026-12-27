//! Async unit tests for [`super::execute_base_json_rpc`] terminal HTTP/protocol failures, transient retry backoff, and retry budget exhaustion driven by [`clock_port::port_substitute::ClockPortSubstitute`] and [`super::ScriptedBaseRpcWireExchange`].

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
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteServiceState,
    build_clock_port_substitute,
};
use serde_json::json;

use crate::error::{BaseChainErrorDetail, BaseHttpStatusCode, BaseRpcTransportReason};
use crate::settings::{
    BaseChainAdapterSettingsOverrides, BaseEndpointRole,
    BaseRetryAndDeadlineSettingsConstructorParamsOverrides, build_base_chain_adapter_settings,
    build_base_retry_and_deadline_settings,
};

use super::{
    BaseRpcTransportConfigOverrides, BaseRpcTransportDepsOverrides,
    BaseRpcTransportParamsOverrides, BaseRpcTransportPayloadOverrides, BaseRpcWireFault,
    BaseRpcWireResponseOverrides, ExecuteBaseJsonRpcFn, ScriptedBaseRpcWireExchange,
    build_base_rpc_transport_config, build_base_rpc_transport_deps,
    build_base_rpc_transport_params, build_base_rpc_transport_payload,
    build_base_rpc_wire_response, execute_base_json_rpc, mock_execute_base_json_rpc,
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(future)
}

// Covers: XA-01@v2, XA-10@v3, BRANCH-EXEC-TERMINAL-HTTP-OR-PROTOCOL-FAILURE
// Contract: execute_base_json_rpc surfaces ResponseOversized, terminal 4xx HTTP rejection, and JSON-RPC protocol errors immediately without retrying.
// Arrange: config with 3 retries enabled and scripted responses for ResponseOversized, HTTP 400, and JSON-RPC error object.
// Act: await execute_base_json_rpc on each.
// Assert: each fails after exactly 1 wire call with the exact BaseRpcTransportReason and status/json_rpc_code metadata.
#[test]
fn execute_surfaces_terminal_http_and_protocol_failures_without_retry() {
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
        let cases = [
            (
                "wire_response_oversized",
                "BRANCH-EXEC-TERMINAL-HTTP-OR-PROTOCOL-FAILURE",
                vec![Err(BaseRpcWireFault::ResponseOversized)],
                BaseRpcTransportReason::ResponsePayloadOversized,
                None,
                None,
            ),
            (
                "http_400_terminal_rejection",
                "BRANCH-EXEC-TERMINAL-HTTP-OR-PROTOCOL-FAILURE",
                vec![Ok(build_base_rpc_wire_response(
                    BaseRpcWireResponseOverrides {
                        http_status_code: Some(400_u16),
                        ..Default::default()
                    },
                ))],
                BaseRpcTransportReason::HttpStatusRejected,
                Some(BaseHttpStatusCode::try_new(400_u16).expect("valid HTTP code")),
                None,
            ),
            (
                "json_rpc_error_object",
                "BRANCH-EXEC-TERMINAL-HTTP-OR-PROTOCOL-FAILURE",
                vec![Ok(build_base_rpc_wire_response(
                    BaseRpcWireResponseOverrides {
                        body_bytes: Some(
                            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"limit exceeded"}}"#
                                .to_vec(),
                        ),
                        ..Default::default()
                    },
                ))],
                BaseRpcTransportReason::JsonRpcProtocolError,
                Some(BaseHttpStatusCode::try_new(200_u16).expect("valid HTTP code")),
                Some(-32005_i64),
            ),
        ];

        // Act
        for (
            case_name,
            branch_tag,
            outcomes,
            expected_reason,
            expected_status,
            expected_rpc_code,
        ) in cases
        {
            let clock =
                build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                    declaration: Some(declaration.clone()),
                    initial_service_state: Some(ClockSubstituteServiceState::Operational),
                    auto_step_millis: Some(0_u64),
                    ..Default::default()
                });
            let member = build_wired_clock_member(
                Box::new(clock),
                WiredClockMemberOverrides {
                    declaration: Some(declaration.clone()),
                },
            );
            let clock_deps = build_call_clock_deps(
                BTreeMap::from([(ClockIdentifier::OsClock, member)]),
                CallClockDepsOverrides::default(),
            );
            let wire = ScriptedBaseRpcWireExchange::new(outcomes);
            let deps = build_base_rpc_transport_deps(
                clock_deps,
                Box::new(wire.clone()),
                BaseRpcTransportDepsOverrides::default(),
            );
            let outcome = execute_base_json_rpc(
                &deps,
                build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                    config: Some(config.clone()),
                    ..Default::default()
                }),
                build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
            )
            .await;

            // Assert
            assert_eq!(
                outcome,
                Err(Box::new(BaseChainErrorDetail::RpcTransport {
                    endpoint_role: BaseEndpointRole::QuorumRpc,
                    reason: expected_reason,
                    attempts_made: 1_u8,
                    http_status_code: expected_status,
                    json_rpc_code: expected_rpc_code,
                })),
                "case {case_name} ({branch_tag}): expected terminal transport failure"
            );
            assert_eq!(
                wire.recorded_calls().len(),
                1_usize,
                "case {case_name} ({branch_tag}): terminal failure must not retry"
            );
        }
    });
}

// Covers: XA-01@v2, XA-06@v3, XA-10@v3, XA-11@v2, BRANCH-EXEC-TRANSIENT-RETRY-WAIT-AND-BACKOFF, BRANCH-EXEC-SUCCESS
// Contract: execute_base_json_rpc retries transient wire faults and 503/429 HTTP responses via wait_clock_retry exponential backoff and succeeds on recovery, while propagating wait_clock_retry ClockError unchanged.
// Arrange: config with 2 retries (base 250 ms, max 5000 ms), operational clock, and scripted sequence [ConnectionRefused, HTTP 503, HTTP 200 valid JSON-RPC]; plus a second run where wait_clock_retry fails.
// Act: await execute_base_json_rpc on both runs and verify mock_execute_base_json_rpc matches ExecuteBaseJsonRpcFn.
// Assert: recovery run succeeds with attempts_made == 3, accumulated retry wait == 250 + 500 = 750 ms, and result == "0x2105"; wait-error run returns Clock { operation: RetryBackoffWait, .. }.
#[test]
fn execute_retries_transient_failures_and_succeeds() {
    block_on(async {
        // Arrange
        let settings = build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides {
            retry_and_deadline: Some(build_base_retry_and_deadline_settings(
                BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(10_000_u64),
                    max_retry_attempts: Some(2_u8),
                    retry_base_backoff_millis: Some(250_u64),
                    retry_max_backoff_millis: Some(5_000_u64),
                },
            )),
            ..Default::default()
        });
        let config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides {
            settings: Some(settings),
        });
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
                declaration: Some(declaration.clone()),
            },
        );
        let clock_deps = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member)]),
            CallClockDepsOverrides::default(),
        );
        let wire = ScriptedBaseRpcWireExchange::new(vec![
            Err(BaseRpcWireFault::ConnectionRefused),
            Ok(build_base_rpc_wire_response(BaseRpcWireResponseOverrides {
                http_status_code: Some(503_u16),
                body_bytes: Some(Vec::new()),
                ..Default::default()
            })),
            Ok(build_base_rpc_wire_response(
                BaseRpcWireResponseOverrides::default(),
            )),
        ]);
        let deps = build_base_rpc_transport_deps(
            clock_deps,
            Box::new(wire.clone()),
            BaseRpcTransportDepsOverrides::default(),
        );

        let clock_wait =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                initial_service_state: Some(ClockSubstituteServiceState::Operational),
                auto_step_millis: Some(0_u64),
                ..Default::default()
            });
        let member_wait = build_wired_clock_member(
            Box::new(clock_wait),
            WiredClockMemberOverrides {
                declaration: Some(declaration),
            },
        );
        let clock_deps_wait = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member_wait)]),
            CallClockDepsOverrides::default(),
        );
        let wire_wait =
            ScriptedBaseRpcWireExchange::new(vec![Err(BaseRpcWireFault::ConnectionRefused)]);
        let deps_wait = build_base_rpc_transport_deps(
            clock_deps_wait,
            Box::new(wire_wait),
            BaseRpcTransportDepsOverrides::default(),
        );

        // Act
        let unpolled = execute_base_json_rpc(
            &deps,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config.clone()),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        );
        drop(unpolled);
        let unpolled_invocations = clock.snapshot().invocation_count;
        let unpolled_calls_empty = wire.recorded_calls().is_empty();

        let response = execute_base_json_rpc(
            &deps,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config.clone()),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides {
                retry_jitter_millis_per_attempt: Some(vec![0_u64, 0_u64]),
                ..Default::default()
            }),
        )
        .await
        .expect("transient failures recover on third attempt");

        let wait_err = execute_base_json_rpc(
            &deps_wait,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config.clone()),
                clock_wait_authority: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;

        let _real_fn: ExecuteBaseJsonRpcFn = execute_base_json_rpc;
        let mock_fn: ExecuteBaseJsonRpcFn = mock_execute_base_json_rpc;
        let mock_resp = mock_fn(
            &deps,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(config),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await
        .expect("mock_execute_base_json_rpc succeeds");

        // Assert
        assert_eq!(unpolled_invocations, 0_u64);
        assert!(unpolled_calls_empty);
        assert_eq!(response.request_id(), 1_u64);
        assert_eq!(response.result_json(), &json!("0x2105"));
        assert_eq!(response.attempts_made(), 3_u8);
        assert_eq!(response.endpoint_role(), BaseEndpointRole::QuorumRpc);
        assert_eq!(response.endpoint_index(), 0_usize);
        assert_eq!(wire.recorded_calls().len(), 3_usize);
        assert_eq!(clock.snapshot().accumulated_retry_wait_millis, 750_u64);
        assert!(matches!(
            wait_err.err().as_deref(),
            Some(BaseChainErrorDetail::Clock {
                operation: ClockOperationKind::RetryBackoffWait,
                ..
            })
        ));
        assert_eq!(mock_resp.result_json(), &json!("0x2105"));
    });
}

// Covers: XA-10@v3, BRANCH-EXEC-RETRY-BUDGET-EXHAUSTED
// Contract: execute_base_json_rpc returns RetryBudgetExhausted when max_retry_attempts >= 1 is exhausted, and returns the observed ConnectionRefused/CallDeadlineExpired/HttpStatusRejected reason when max_retry_attempts == 0.
// Arrange: a 1-retry config encountering 2 transient 503 responses, and a 0-retry config encountering ConnectionRefused.
// Act: await execute_base_json_rpc on both.
// Assert: 1-retry run returns RetryBudgetExhausted with attempts_made == 2 and http_status_code Some(503); 0-retry run returns ConnectionRefused with attempts_made == 1.
#[test]
fn execute_halts_when_retry_budget_exhausted() {
    block_on(async {
        // Arrange
        let one_retry_settings =
            build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides {
                retry_and_deadline: Some(build_base_retry_and_deadline_settings(
                    BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                        call_deadline_millis: Some(10_000_u64),
                        max_retry_attempts: Some(1_u8),
                        retry_base_backoff_millis: Some(25_u64),
                        retry_max_backoff_millis: Some(100_u64),
                    },
                )),
                ..Default::default()
            });
        let one_retry_config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides {
            settings: Some(one_retry_settings),
        });
        let mut one_retry_forms = BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(one_retry_config.freshness_window_bounds()),
        ]);
        if let Some(retry_bounds) = one_retry_config.retry_backoff_bounds() {
            one_retry_forms.insert(ClockRequestForm::RetryBackoffWait(retry_bounds));
        }
        let one_retry_declaration = build_clock_declaration(ClockDeclarationOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            accepted_request_forms: Some(one_retry_forms),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
        let clock_1 = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(one_retry_declaration.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::Operational),
            auto_step_millis: Some(0_u64),
            ..Default::default()
        });
        let member_1 = build_wired_clock_member(
            Box::new(clock_1),
            WiredClockMemberOverrides {
                declaration: Some(one_retry_declaration),
            },
        );
        let clock_deps_1 = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member_1)]),
            CallClockDepsOverrides::default(),
        );
        let wire_1 = ScriptedBaseRpcWireExchange::new(vec![
            Ok(build_base_rpc_wire_response(BaseRpcWireResponseOverrides {
                http_status_code: Some(503_u16),
                body_bytes: Some(Vec::new()),
                ..Default::default()
            })),
            Ok(build_base_rpc_wire_response(BaseRpcWireResponseOverrides {
                http_status_code: Some(503_u16),
                body_bytes: Some(Vec::new()),
                ..Default::default()
            })),
        ]);
        let deps_1 = build_base_rpc_transport_deps(
            clock_deps_1,
            Box::new(wire_1.clone()),
            BaseRpcTransportDepsOverrides::default(),
        );

        let zero_retry_settings =
            build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides {
                retry_and_deadline: Some(build_base_retry_and_deadline_settings(
                    BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                        call_deadline_millis: Some(10_000_u64),
                        max_retry_attempts: Some(0_u8),
                        retry_base_backoff_millis: Some(25_u64),
                        retry_max_backoff_millis: Some(100_u64),
                    },
                )),
                ..Default::default()
            });
        let zero_retry_config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides {
            settings: Some(zero_retry_settings),
        });
        let zero_retry_forms = BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(zero_retry_config.freshness_window_bounds()),
        ]);
        let zero_retry_declaration = build_clock_declaration(ClockDeclarationOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            accepted_request_forms: Some(zero_retry_forms),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
        let clock_2 = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(zero_retry_declaration.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::Operational),
            auto_step_millis: Some(0_u64),
            ..Default::default()
        });
        let member_2 = build_wired_clock_member(
            Box::new(clock_2),
            WiredClockMemberOverrides {
                declaration: Some(zero_retry_declaration),
            },
        );
        let clock_deps_2 = build_call_clock_deps(
            BTreeMap::from([(ClockIdentifier::OsClock, member_2)]),
            CallClockDepsOverrides::default(),
        );
        let wire_2 =
            ScriptedBaseRpcWireExchange::new(vec![Err(BaseRpcWireFault::ConnectionRefused)]);
        let deps_2 = build_base_rpc_transport_deps(
            clock_deps_2,
            Box::new(wire_2.clone()),
            BaseRpcTransportDepsOverrides::default(),
        );

        // Act
        let one_retry_res = execute_base_json_rpc(
            &deps_1,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(one_retry_config),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;
        let zero_retry_res = execute_base_json_rpc(
            &deps_2,
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides {
                config: Some(zero_retry_config),
                ..Default::default()
            }),
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides::default()),
        )
        .await;

        // Assert
        assert_eq!(
            one_retry_res,
            Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseRpcTransportReason::RetryBudgetExhausted,
                attempts_made: 2_u8,
                http_status_code: Some(
                    BaseHttpStatusCode::try_new(503_u16).expect("valid HTTP code")
                ),
                json_rpc_code: None,
            }))
        );
        assert_eq!(wire_1.recorded_calls().len(), 2_usize);
        assert_eq!(
            zero_retry_res,
            Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseRpcTransportReason::ConnectionRefused,
                attempts_made: 1_u8,
                http_status_code: None,
                json_rpc_code: None,
            }))
        );
        assert_eq!(wire_2.recorded_calls().len(), 1_usize);
    });
}
