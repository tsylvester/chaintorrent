//! Contract-runner conformance tests (`ipc_port::call`, `ipc_port::port_substitute`) and `telemetry_capture::capture` instrumentation assertions for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use entropy_port::port_substitute::EntropySubstituteInitialState;
use ipc_port::call::{
    IpcCallDeps, IpcContractFixturePayloadOverrides, IpcContractRunnerParamsOverrides,
    SharedIpcPort, build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
    run_ipc_consumer_contract, run_ipc_producer_contract,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcIdentifier, IpcOperationIdentifier, MIN_IPC_DEADLINE_MILLIS,
};
use ipc_port::port::IIpcPort;
use ipc_port::port_substitute::{
    IpcPortContractDeps, IpcSubstituteServiceState, run_ipc_port_contract,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::UNIX_SOCKET_IPC_IDENTIFIER;
use crate::settings::UnixSocketIpcSettingsConstructorParamsOverrides;

use super::test::{
    TEST_DIGEST_KEY_BYTES, TEST_OBSERVED_UNIX_MILLIS, make_adapter_with,
    make_default_presence_adapter, make_digest_key, make_installing_principal, make_invoke_payload,
    make_peer_creds_principal, make_port_params_for, make_settings_and_bundle, run_async,
    run_async_paused,
};
use super::{
    IssuePresenceNonceParamsOverrides, TestPromptBehavior, TestTransportBehavior,
    TestUnixSocketPresencePrompt, TestUnixSocketTransport, UNIX_SOCKET_ADAPTER_TRACING_TARGET,
    build_issue_presence_nonce_params,
};

fn build_contract_adapter_for_state(
    state: IpcSubstituteServiceState,
    settings_overrides: UnixSocketIpcSettingsConstructorParamsOverrides,
) -> (
    SharedIpcPort,
    crate::declaration::UnixSocketIpcDeclarationBundle,
) {
    let (settings, bundle) = make_settings_and_bundle(settings_overrides);
    let (prompt_behavior, transport_behavior) = match state {
        IpcSubstituteServiceState::Normal => (
            TestPromptBehavior::Approved,
            TestTransportBehavior::EchoOk {
                response_body: b"contract-ok".to_vec(),
            },
        ),
        IpcSubstituteServiceState::InboundQueueSaturated => (
            TestPromptBehavior::Approved,
            TestTransportBehavior::ExchangePendingForever,
        ),
        IpcSubstituteServiceState::DeadlineExceeded => (
            TestPromptBehavior::Approved,
            TestTransportBehavior::ExchangePendingForever,
        ),
        IpcSubstituteServiceState::PeerCredentialsRejected => (
            TestPromptBehavior::Approved,
            TestTransportBehavior::PeerCredentialsRejected {
                response_body: b"contract-ok".to_vec(),
            },
        ),
        IpcSubstituteServiceState::PresencePromptRejected => (
            TestPromptBehavior::Declined,
            TestTransportBehavior::EchoOk {
                response_body: b"contract-ok".to_vec(),
            },
        ),
        IpcSubstituteServiceState::PreEffectTransportFault => (
            TestPromptBehavior::Approved,
            TestTransportBehavior::PreEffectFault,
        ),
        IpcSubstituteServiceState::PostCustodyTransportFault => (
            TestPromptBehavior::Approved,
            TestTransportBehavior::PostCustodyFault {
                response_body: b"contract-ok".to_vec(),
            },
        ),
    };
    let adapter = make_adapter_with(
        settings,
        bundle.clone(),
        Some(Arc::new(TestUnixSocketPresencePrompt::new(prompt_behavior))),
        Arc::new(TestUnixSocketTransport::new(transport_behavior)),
        Some(EntropySubstituteInitialState::SeededHealthy { seed: 707 }),
    );
    (Arc::new(adapter), bundle)
}

// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-INVOKE-NON-PRESENCE-SUCCESS, BRANCH-INVOKE-CONFIRMED-PRESENCE-SUCCESS, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-AND-RECEIPT-DECODE-REFUSAL, BRANCH-INVOKE-AUTHORITY-PRINCIPAL-AUTH-OR-FINGERPRINT-REFUSAL
// Contract: UnixSocketIpcAdapter satisfies both run_ipc_producer_contract and run_ipc_consumer_contract from ipc_port::call across all declared forms and operations.
// Arrange: healthy UnixSocketIpcAdapter registered under IpcIdentifier::UnixSocket in IpcCallDeps with matching fingerprint_digest_key.
// Act: await run_ipc_producer_contract and run_ipc_consumer_contract.
// Assert: both contract runners succeed for IpcIdentifier::UnixSocket with non-zero verified counts.
#[test]
fn unix_socket_adapter_passes_ipc_producer_and_consumer_contracts() {
    run_async(async {
        // Arrange
        let (port, bundle) = build_contract_adapter_for_state(
            IpcSubstituteServiceState::Normal,
            UnixSocketIpcSettingsConstructorParamsOverrides::default(),
        );
        let deps = IpcCallDeps {
            members: BTreeMap::from([(UNIX_SOCKET_IPC_IDENTIFIER, port)]),
        };
        let runner_params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
            declaration: Some(bundle.member_declaration().clone()),
            sample_count_per_form: Some(2),
            ..Default::default()
        });
        let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
            fingerprint_digest_key: Some(make_digest_key()),
            ..Default::default()
        });

        // Act
        let producer_report =
            run_ipc_producer_contract(&deps, runner_params.clone(), fixture.clone())
                .await
                .expect("producer contract must pass");
        let consumer_report = run_ipc_consumer_contract(&deps, runner_params, fixture)
            .await
            .expect("consumer contract must pass");

        // Assert
        assert_eq!(producer_report.member_id, IpcIdentifier::UnixSocket);
        assert!(producer_report.verified_combinations >= 1);
        assert!(producer_report.verified_samples >= 1);
        assert_eq!(consumer_report.member_id, IpcIdentifier::UnixSocket);
        assert!(consumer_report.verified_accepted_cases >= 1);
        assert!(consumer_report.verified_value_refusals_with_recovery >= 1);
    });
}

// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-INVOKE-QUEUE-OR-CONNECTION-CEILING-SATURATED, BRANCH-INVOKE-PRESENCE-BINDING-TTL-REPLAY-OR-PROMPT-REFUSAL, BRANCH-INVOKE-PRE-EFFECT-TRANSPORT-OR-PEER-CRED-FAILURE, BRANCH-INVOKE-POST-CUSTODY-COMMIT-OR-TRANSPORT-FAULT
// Contract: UnixSocketIpcAdapter satisfies the complete seven-scenario run_ipc_port_contract from ipc_port::port_substitute.
// Arrange: seven UnixSocketIpcAdapter instances wired into IpcPortContractDeps covering every IpcSubstituteServiceState (with queue-saturated pre-occupied via a held pending call).
// Act: await run_ipc_port_contract under paused Tokio time so DeadlineExceeded fires instantaneously without real-time sleep.
// Assert: run_ipc_port_contract succeeds for IpcIdentifier::UnixSocket with verified outer-edge refusals and presence state transitions.
#[test]
fn unix_socket_adapter_passes_full_ipc_port_contract() {
    run_async_paused(async {
        // Arrange
        let base_overrides = UnixSocketIpcSettingsConstructorParamsOverrides {
            max_inbound_queue_depth: Some(1),
            max_concurrent_connections: Some(1),
            request_deadline_millis: Some(MIN_IPC_DEADLINE_MILLIS),
            ..Default::default()
        };
        let mut scenarios = BTreeMap::new();
        let mut normal_bundle = None;
        let mut saturated_port_holder = None;

        for state in IpcSubstituteServiceState::ALL {
            let (port, bundle) = build_contract_adapter_for_state(state, base_overrides.clone());
            if state == IpcSubstituteServiceState::Normal {
                normal_bundle = Some(bundle.clone());
            }
            if state == IpcSubstituteServiceState::InboundQueueSaturated {
                saturated_port_holder = Some((Arc::clone(&port), bundle));
            }
            scenarios.insert(
                state,
                IpcCallDeps {
                    members: BTreeMap::from([(UNIX_SOCKET_IPC_IDENTIFIER, port)]),
                },
            );
        }

        // Occupy the single bounded queue slot on the InboundQueueSaturated adapter instance.
        let (sat_port, sat_bundle) = saturated_port_holder.expect("saturated port");
        let sat_principal = make_installing_principal(0x11);
        let sat_params = make_port_params_for(&sat_bundle, sat_principal.clone());
        let sat_payload = make_invoke_payload(
            &sat_bundle,
            IpcOperationIdentifier::StatusHealth,
            [0xAA_u8; CORRELATION_ID_BYTE_LENGTH],
            make_peer_creds_principal(
                sat_principal,
                IpcCallerAuthorityTier::ControlPrincipal,
                true,
            ),
            None,
            TEST_OBSERVED_UNIX_MILLIS,
            b"hold".to_vec(),
        );
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut held_saturated_future = sat_port.invoke(sat_params, sat_payload);
        assert!(matches!(
            held_saturated_future.as_mut().poll(&mut cx),
            std::task::Poll::Pending
        ));

        let contract_deps = IpcPortContractDeps { scenarios };
        let runner_params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
            declaration: Some(
                normal_bundle
                    .expect("normal bundle")
                    .member_declaration()
                    .clone(),
            ),
            sample_count_per_form: Some(2),
            ..Default::default()
        });
        let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
            fingerprint_digest_key: Some(make_digest_key()),
            ..Default::default()
        });

        // Act
        let report = run_ipc_port_contract(&contract_deps, runner_params, fixture)
            .await
            .expect("full port contract must pass");
        drop(held_saturated_future);

        // Assert
        assert_eq!(report.member_id, IpcIdentifier::UnixSocket);
        assert!(report.verified_outer_edge_refusals >= 1);
        assert!(report.verified_presence_state_transitions >= 1);
    });
}

// Covers: RO-04, RO-05@v2, XA-02@v2, XA-04, BRANCH-ISSUE-NONCE-SUCCESS, BRANCH-INVOKE-CONFIRMED-PRESENCE-SUCCESS, BRANCH-INVOKE-PRESENCE-BINDING-TTL-REPLAY-OR-PROMPT-REFUSAL
// Contract: Adapter operations emit direct secret-free tracing spans carrying run_key, stage_id, member_id, and endpoint_label, structured outcome and setting-named events, and zero duration fields or raw secret bytes.
// Arrange: armed telemetry_capture::capture targeting UNIX_SOCKET_ADAPTER_TRACING_TARGET, an approved adapter, and a presence-required IdentityCreate call plus an expired-TTL call.
// Act: issue a presence nonce, invoke with an expired timestamp, recover the nonce, invoke with a valid timestamp, and finish capture.
// Assert: spans carry run_key/stage_id/member_id/endpoint_label, events record outcome="ok", outcome="err", setting="presence_ttl_millis", zero duration fields, and zero leaked secret bytes.
#[test]
fn telemetry_capture_records_secret_free_zero_duration_spans_and_events() {
    run_async(async {
        // Arrange
        let adapter = make_default_presence_adapter(
            Arc::new(TestUnixSocketPresencePrompt::approved()),
            Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec())),
        );
        let principal = make_installing_principal(0x44);
        let corr = [0x66_u8; CORRELATION_ID_BYTE_LENGTH];
        let port_params = make_port_params_for(adapter.declaration_bundle(), principal.clone());
        let secret_str = std::str::from_utf8(TEST_DIGEST_KEY_BYTES).expect("ascii");

        // Act
        let guard = arm(ArmCaptureParams {
            targets: vec![UNIX_SOCKET_ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 64,
        });
        let nonce = adapter
            .issue_presence_nonce(build_issue_presence_nonce_params(
                IssuePresenceNonceParamsOverrides {
                    operation: Some(IpcOperationIdentifier::IdentityCreate),
                    correlation_id: Some(corr),
                    principal: Some(principal.clone()),
                    ..Default::default()
                },
            ))
            .await
            .expect("nonce issued");
        let expired_payload = make_invoke_payload(
            adapter.declaration_bundle(),
            IpcOperationIdentifier::IdentityCreate,
            corr,
            make_peer_creds_principal(
                principal.clone(),
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                true,
            ),
            Some(nonce),
            1_700_000_999_000_u64,
            b"create".to_vec(),
        );
        let expired_err = adapter
            .invoke(port_params.clone(), expired_payload)
            .await
            .expect_err("expired");
        let recovered_nonce = expired_err
            .into_unconsumed_inputs()
            .presence_nonce
            .expect("recovered nonce");
        let ok_payload = make_invoke_payload(
            adapter.declaration_bundle(),
            IpcOperationIdentifier::IdentityCreate,
            corr,
            make_peer_creds_principal(
                principal,
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                true,
            ),
            Some(recovered_nonce),
            TEST_OBSERVED_UNIX_MILLIS,
            b"create".to_vec(),
        );
        let _ = adapter
            .invoke(port_params, ok_payload)
            .await
            .expect("confirmed");
        let captured = guard.finish();

        // Assert
        assert!(captured.spans.len() >= 4);
        for span in &captured.spans {
            assert_eq!(span.target, UNIX_SOCKET_ADAPTER_TRACING_TARGET);
            assert!(span.field("run_key").is_some());
            assert!(span.field("stage_id").is_some());
            assert!(span.field("member_id").is_some());
            assert!(span.field("endpoint_label").is_some());
            for (k, v) in &span.fields {
                assert!(
                    !k.contains("duration") && !k.contains("elapsed") && !k.contains("latency")
                );
                assert!(!v.contains(secret_str));
            }
        }
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.field("member_id") == Some("os"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting") == Some("presence_ttl_millis"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok")
                    && e.field("presence_outcome") == Some("confirmed"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
        for event in &captured.events {
            for (k, v) in &event.fields {
                assert!(
                    !k.contains("duration") && !k.contains("elapsed") && !k.contains("latency")
                );
                assert!(!v.contains(secret_str));
            }
        }
    });
}
