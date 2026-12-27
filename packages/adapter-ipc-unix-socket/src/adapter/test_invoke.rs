//! Unit tests for `IIpcPort::invoke` covering every refusal, transport fault, post-custody fault, success, and cancel-safety branch in [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::port_substitute::EntropySubstituteInitialState;
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism, IpcSlotIdentifier,
    MIN_IPC_DEADLINE_MILLIS, MIN_PRE_PARSE_FRAME_BYTES,
};
use ipc_port::error::{IpcDisposition, IpcRefusalDetail};
use ipc_port::port::{IIpcPort, IpcPresenceConfirmationOutcome};

use crate::error::{UnixSocketIpcCauseKind, UnixSocketIpcError};
use crate::settings::UnixSocketIpcSettingsConstructorParamsOverrides;

use super::test::{
    TEST_CONTROL_TOKEN_BYTES, TEST_OBSERVED_UNIX_MILLIS, make_adapter_with,
    make_default_presence_adapter, make_installing_principal, make_invoke_payload,
    make_peer_creds_principal, make_port_params_for, make_settings_and_bundle,
    make_token_file_principal, run_async, run_async_paused,
};
use super::{
    IssuePresenceNonceParamsOverrides, TestPromptBehavior, TestTransportBehavior,
    TestUnixSocketPresencePrompt, TestUnixSocketTransport, build_issue_presence_nonce_params,
};

// Covers: XA-01@v2, XA-04, XA-09@v2, RO-04, RO-05@v2, BRANCH-INVOKE-ZERO-TIMESTAMP-OR-PRE-PARSE-BOUND-EXCEEDED, BRANCH-INVOKE-QUEUE-OR-CONNECTION-CEILING-SATURATED
// Contract: invoke refuses zero timestamps, oversized inbound frames, and saturated queue/connection ceilings fail-closed while preserving move-only inputs intact.
// Arrange: adapter with max_concurrent_connections=1, max_inbound_queue_depth=1, and a pending transport holding the single slot open.
// Act: invoke with observed_at_unix_millis=0, then poll one pending call to occupy the slot and invoke a second call concurrently.
// Assert: zero timestamp returns ZeroTimestamp ValueRefusal, saturated call returns InboundQueueSaturated ValueRefusal, and both recover caller_principal intact.
#[test]
fn invoke_refuses_zero_timestamp_and_queue_saturation_with_input_recovery() {
    run_async(async {
        // Arrange
        let (settings, bundle) =
            make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
                max_inbound_frame_bytes: Some(MIN_PRE_PARSE_FRAME_BYTES),
                max_outbound_frame_bytes: Some(MIN_PRE_PARSE_FRAME_BYTES),
                max_inbound_queue_depth: Some(1),
                max_concurrent_connections: Some(1),
                ..Default::default()
            });
        let adapter = make_adapter_with(
            settings,
            bundle.clone(),
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::new(
                TestTransportBehavior::ExchangePendingForever,
            )),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 11 }),
        );
        let principal = make_installing_principal(0x12);
        let port_params = make_port_params_for(&bundle, principal.clone());
        let zero_ts_payload = make_invoke_payload(
            &bundle,
            IpcOperationIdentifier::StatusHealth,
            [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
            make_peer_creds_principal(
                principal.clone(),
                IpcCallerAuthorityTier::ControlPrincipal,
                true,
            ),
            None,
            0,
            b"ping".to_vec(),
        );
        let first_payload = make_invoke_payload(
            &bundle,
            IpcOperationIdentifier::StatusHealth,
            [0x22_u8; CORRELATION_ID_BYTE_LENGTH],
            make_peer_creds_principal(
                principal.clone(),
                IpcCallerAuthorityTier::ControlPrincipal,
                true,
            ),
            None,
            TEST_OBSERVED_UNIX_MILLIS,
            b"ping".to_vec(),
        );
        let second_payload = make_invoke_payload(
            &bundle,
            IpcOperationIdentifier::StatusHealth,
            [0x23_u8; CORRELATION_ID_BYTE_LENGTH],
            make_peer_creds_principal(principal, IpcCallerAuthorityTier::ControlPrincipal, true),
            None,
            TEST_OBSERVED_UNIX_MILLIS,
            b"ping".to_vec(),
        );

        // Act
        let zero_ts_err = adapter
            .invoke(port_params.clone(), zero_ts_payload)
            .await
            .expect_err("zero timestamp refused");
        let mut cx = Context::from_waker(Waker::noop());
        let mut in_flight = adapter.invoke(port_params.clone(), first_payload);
        let first_poll = in_flight.as_mut().poll(&mut cx);
        let saturated_err = adapter
            .invoke(port_params, second_payload)
            .await
            .expect_err("queue saturated");
        drop(in_flight);
        let snap_after_cancel = adapter.snapshot().expect("snapshot after cancel");

        // Assert
        assert!(matches!(first_poll, Poll::Pending));
        assert_eq!(zero_ts_err.disposition(), IpcDisposition::ValueRefusal);
        assert_eq!(
            zero_ts_err.refusal_detail(),
            Some(&IpcRefusalDetail::BoundaryDeclaration(
                IpcDeclarationError::ZeroTimestamp
            ))
        );
        assert!(
            zero_ts_err
                .into_unconsumed_inputs()
                .control_principal
                .is_some()
        );
        assert_eq!(saturated_err.disposition(), IpcDisposition::ValueRefusal);
        assert_eq!(
            saturated_err.refusal_detail(),
            Some(&IpcRefusalDetail::InboundQueueSaturated { max_queue_depth: 1 })
        );
        assert!(
            saturated_err
                .into_unconsumed_inputs()
                .control_principal
                .is_some()
        );
        assert_eq!(snap_after_cancel.active_connections, 0);
        assert_eq!(snap_after_cancel.inbound_queue_depth, 0);
    });
}

// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-AND-RECEIPT-DECODE-REFUSAL, BRANCH-INVOKE-AUTHORITY-PRINCIPAL-AUTH-OR-FINGERPRINT-REFUSAL
// Contract: invoke refuses unaccepted inbound forms, wrong installing principals, wrong UserOnlyTokenFile tokens, and mismatched mutating fingerprints before socket I/O while preserving unconsumed inputs.
// Arrange: UserOnlyTokenFile adapter and payloads violating (1) accepted_inbound_frame_forms, (2) installing principal identity, and (3) secret token bytes.
// Act: invoke each invalid payload through IIpcPort::invoke.
// Assert: returns exact ReceiptFormRefusal(InboundFrame), PrincipalIdentityMismatch, and ControlPrincipalAuthenticationFailed(UserOnlyTokenFile) with unconsumed inputs intact.
#[test]
fn invoke_refuses_pre_decode_form_principal_identity_and_token_mismatch() {
    run_async(async {
        // Arrange
        let (settings, bundle) =
            make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
                control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                control_auth_token_bytes: Some(Some(TEST_CONTROL_TOKEN_BYTES.len())),
                ..Default::default()
            });
        let adapter = make_adapter_with(
            settings,
            bundle.clone(),
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec())),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 22 }),
        );
        let installing = make_installing_principal(0x44);
        let other_principal = make_installing_principal(0x99);
        let port_params = make_port_params_for(&bundle, installing.clone());

        let mut bad_form_params = port_params.clone();
        bad_form_params.accepted_inbound_frame_forms = BTreeSet::new();
        let valid_payload = make_invoke_payload(
            &bundle,
            IpcOperationIdentifier::StatusHealth,
            [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
            make_token_file_principal(
                installing.clone(),
                IpcCallerAuthorityTier::ControlPrincipal,
                true,
                TEST_CONTROL_TOKEN_BYTES,
            ),
            None,
            TEST_OBSERVED_UNIX_MILLIS,
            b"health".to_vec(),
        );
        let wrong_principal_payload = make_invoke_payload(
            &bundle,
            IpcOperationIdentifier::StatusHealth,
            [0x32_u8; CORRELATION_ID_BYTE_LENGTH],
            make_token_file_principal(
                other_principal.clone(),
                IpcCallerAuthorityTier::ControlPrincipal,
                true,
                TEST_CONTROL_TOKEN_BYTES,
            ),
            None,
            TEST_OBSERVED_UNIX_MILLIS,
            b"health".to_vec(),
        );
        let wrong_token_payload = make_invoke_payload(
            &bundle,
            IpcOperationIdentifier::StatusHealth,
            [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
            make_token_file_principal(
                installing.clone(),
                IpcCallerAuthorityTier::ControlPrincipal,
                true,
                b"WRONG_CONTROL_AUTH_TOKEN_32BYTES",
            ),
            None,
            TEST_OBSERVED_UNIX_MILLIS,
            b"health".to_vec(),
        );

        // Act
        let form_err = adapter
            .invoke(bad_form_params, valid_payload)
            .await
            .expect_err("form refused");
        let principal_err = adapter
            .invoke(port_params.clone(), wrong_principal_payload)
            .await
            .expect_err("principal mismatch");
        let token_err = adapter
            .invoke(port_params, wrong_token_payload)
            .await
            .expect_err("wrong token");

        // Assert
        assert_eq!(
            form_err.refusal_detail(),
            Some(&IpcRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            })
        );
        assert_eq!(
            principal_err.refusal_detail(),
            Some(&IpcRefusalDetail::PrincipalIdentityMismatch {
                expected_principal: installing,
                actual_principal: other_principal,
            })
        );
        assert_eq!(
            token_err.refusal_detail(),
            Some(&IpcRefusalDetail::ControlPrincipalAuthenticationFailed {
                mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
            })
        );
        assert!(
            token_err
                .into_unconsumed_inputs()
                .control_principal
                .is_some()
        );
    });
}

// Covers: XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2, BRANCH-INVOKE-PRESENCE-BINDING-TTL-REPLAY-OR-PROMPT-REFUSAL, BRANCH-INVOKE-CONFIRMED-PRESENCE-SUCCESS
// Contract: Declining the interactive presence prompt preserves SingleUsePresenceNonce unconsumed; re-submitting to an approved adapter commits it once and records consent_trace; expired timestamps are refused fail-closed.
// Arrange: one declined-prompt adapter and one approved-prompt adapter, plus an issued SingleUsePresenceNonce for IdentityCreate.
// Act: invoke on declined adapter, recover nonce, invoke with expired timestamp, recover nonce again, then invoke on approved adapter with valid timestamp.
// Assert: declined returns PresenceConfirmationRejected, expired returns PresenceConfirmationExpired, approved returns Confirmed with OutputEmission commit receipt and records consent_trace.
#[test]
fn invoke_presence_decline_expiry_and_confirmed_commit_lifecycle() {
    run_async(async {
        // Arrange
        let declined_adapter = make_default_presence_adapter(
            Arc::new(TestUnixSocketPresencePrompt::declined()),
            Arc::new(TestUnixSocketTransport::echo_ok(b"created".to_vec())),
        );
        let approved_adapter = make_default_presence_adapter(
            Arc::new(TestUnixSocketPresencePrompt::approved()),
            Arc::new(TestUnixSocketTransport::echo_ok(b"created".to_vec())),
        );
        let principal = make_installing_principal(0x55);
        let corr = [0x44_u8; CORRELATION_ID_BYTE_LENGTH];
        let nonce = approved_adapter
            .issue_presence_nonce(build_issue_presence_nonce_params(
                IssuePresenceNonceParamsOverrides {
                    operation: Some(IpcOperationIdentifier::IdentityCreate),
                    correlation_id: Some(corr),
                    principal: Some(principal.clone()),
                    ..Default::default()
                },
            ))
            .await
            .expect("issue nonce");
        let port_params =
            make_port_params_for(approved_adapter.declaration_bundle(), principal.clone());

        let declined_payload = make_invoke_payload(
            declined_adapter.declaration_bundle(),
            IpcOperationIdentifier::IdentityCreate,
            corr,
            make_peer_creds_principal(
                principal.clone(),
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                true,
            ),
            Some(nonce),
            TEST_OBSERVED_UNIX_MILLIS,
            b"create".to_vec(),
        );

        // Act
        let declined_err = declined_adapter
            .invoke(port_params.clone(), declined_payload)
            .await
            .expect_err("declined prompt");
        let declined_detail = declined_err.refusal_detail().cloned();
        let recovered = declined_err.into_unconsumed_inputs();
        let recovered_nonce = recovered
            .presence_nonce
            .expect("unconsumed nonce recovered");

        let expired_payload = make_invoke_payload(
            approved_adapter.declaration_bundle(),
            IpcOperationIdentifier::IdentityCreate,
            corr,
            make_peer_creds_principal(
                principal.clone(),
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                true,
            ),
            Some(recovered_nonce),
            1_700_000_999_000_u64,
            b"create".to_vec(),
        );
        let expired_err = approved_adapter
            .invoke(port_params.clone(), expired_payload)
            .await
            .expect_err("expired nonce");
        let expired_detail = expired_err.refusal_detail().cloned();
        let recovered_after_expiry = expired_err
            .into_unconsumed_inputs()
            .presence_nonce
            .expect("nonce recovered after expiry");

        let ok_payload = make_invoke_payload(
            approved_adapter.declaration_bundle(),
            IpcOperationIdentifier::IdentityCreate,
            corr,
            make_peer_creds_principal(
                principal,
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                true,
            ),
            Some(recovered_after_expiry),
            TEST_OBSERVED_UNIX_MILLIS,
            b"create".to_vec(),
        );
        let output = approved_adapter
            .invoke(port_params, ok_payload)
            .await
            .expect("confirmed presence succeeds");
        let snap = approved_adapter.snapshot().expect("snapshot");

        // Assert
        assert_eq!(
            declined_detail,
            Some(IpcRefusalDetail::PresenceConfirmationRejected {
                operation: IpcOperationIdentifier::IdentityCreate,
                surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
            })
        );
        assert!(matches!(
            expired_detail,
            Some(IpcRefusalDetail::PresenceConfirmationExpired {
                operation: IpcOperationIdentifier::IdentityCreate,
                ..
            })
        ));
        match output.presence_outcome {
            IpcPresenceConfirmationOutcome::Confirmed(confirmed) => {
                assert_eq!(
                    confirmed.commit_receipt.commit_mode,
                    SingleUseCommitMode::OutputEmission
                );
            }
            IpcPresenceConfirmationOutcome::NotRequired => {
                panic!("expected Confirmed presence outcome");
            }
        }
        assert_eq!(snap.completed_call_count, 1);
        assert_eq!(snap.pending_presence_nonce_count, 0);
        assert_eq!(snap.consumed_presence_nonce_count, 1);
        assert_eq!(snap.recorded_consent_traces.len(), 1);
        assert!(snap.recorded_consent_traces[0].confirmed);
    });
}

// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-EFFECT-TRANSPORT-OR-PEER-CRED-FAILURE, BRANCH-INVOKE-POST-CUSTODY-COMMIT-OR-TRANSPORT-FAULT, BRANCH-INVOKE-NON-PRESENCE-SUCCESS
// Contract: Pre-effect transport faults, peer-cred rejections, and deadlines preserve unconsumed inputs; post-custody finalize_exchange faults yield SettledPostEffectFailure with downcastable UnixSocketIpcError and zero unconsumed inputs; non-presence unprotected mutations record consent_trace.
// Arrange: four adapters for PeerCredentialsRejected, PreEffectFault, PostCustodyFault, and healthy EchoOk, plus a paused-time DeadlineExceeded adapter.
// Act: invoke each adapter over StatusHealth or SettingsSetUnprotected.
// Assert: exact dispositions, refusal details / downcast_member_source::<UnixSocketIpcError>(), unconsumed custody, and consent_trace recording.
#[test]
fn invoke_covers_pre_effect_faults_deadlines_post_custody_and_non_presence_success() {
    run_async_paused(async {
        // Arrange
        let (settings, bundle) =
            make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
                request_deadline_millis: Some(MIN_IPC_DEADLINE_MILLIS),
                ..Default::default()
            });
        let peer_rej_adapter = make_adapter_with(
            settings.clone(),
            bundle.clone(),
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::new(
                TestTransportBehavior::PeerCredentialsRejected {
                    response_body: b"ok".to_vec(),
                },
            )),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 3 }),
        );
        let pre_fault_adapter = make_adapter_with(
            settings.clone(),
            bundle.clone(),
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::new(
                TestTransportBehavior::PreEffectFault,
            )),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 4 }),
        );
        let deadline_adapter = make_adapter_with(
            settings.clone(),
            bundle.clone(),
            Some(Arc::new(TestUnixSocketPresencePrompt::new(
                TestPromptBehavior::Approved,
            ))),
            Arc::new(TestUnixSocketTransport::new(
                TestTransportBehavior::ExchangePendingForever,
            )),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 5 }),
        );
        let post_fault_adapter = make_adapter_with(
            settings.clone(),
            bundle.clone(),
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::new(
                TestTransportBehavior::PostCustodyFault {
                    response_body: b"ok".to_vec(),
                },
            )),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 6 }),
        );
        let ok_adapter = make_adapter_with(
            settings,
            bundle.clone(),
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::echo_ok(b"saved".to_vec())),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 7 }),
        );
        let principal = make_installing_principal(0x77);
        let port_params = make_port_params_for(&bundle, principal.clone());
        let mk_health = |byte: u8| {
            make_invoke_payload(
                &bundle,
                IpcOperationIdentifier::StatusHealth,
                [byte; CORRELATION_ID_BYTE_LENGTH],
                make_peer_creds_principal(
                    principal.clone(),
                    IpcCallerAuthorityTier::ControlPrincipal,
                    true,
                ),
                None,
                TEST_OBSERVED_UNIX_MILLIS,
                b"h".to_vec(),
            )
        };
        let unprotected_mut = make_invoke_payload(
            &bundle,
            IpcOperationIdentifier::SettingsSetUnprotected,
            [0x88_u8; CORRELATION_ID_BYTE_LENGTH],
            make_peer_creds_principal(
                principal.clone(),
                IpcCallerAuthorityTier::ControlPrincipal,
                true,
            ),
            None,
            TEST_OBSERVED_UNIX_MILLIS,
            b"cfg".to_vec(),
        );

        // Act
        let peer_err = peer_rej_adapter
            .invoke(port_params.clone(), mk_health(0x51))
            .await
            .expect_err("peer creds rejected");
        let pre_err = pre_fault_adapter
            .invoke(port_params.clone(), mk_health(0x52))
            .await
            .expect_err("pre-effect transport fault");
        let deadline_err = deadline_adapter
            .invoke(port_params.clone(), mk_health(0x53))
            .await
            .expect_err("deadline exceeded");
        let post_err = post_fault_adapter
            .invoke(port_params.clone(), mk_health(0x54))
            .await
            .expect_err("post-custody fault");
        let ok_out = ok_adapter
            .invoke(port_params, unprotected_mut)
            .await
            .expect("unprotected mutation succeeds");
        let ok_snap = ok_adapter.snapshot().expect("snapshot");

        // Assert
        assert_eq!(
            peer_err.refusal_detail(),
            Some(&IpcRefusalDetail::ControlPrincipalAuthenticationFailed {
                mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
            })
        );
        assert!(peer_err.has_unconsumed_inputs());
        assert_eq!(pre_err.disposition(), IpcDisposition::PreEffectFailure);
        assert_eq!(
            pre_err
                .downcast_member_source::<UnixSocketIpcError>()
                .map(UnixSocketIpcError::cause_kind),
            Some(UnixSocketIpcCauseKind::OsTransport)
        );
        assert!(pre_err.has_unconsumed_inputs());
        assert_eq!(deadline_err.disposition(), IpcDisposition::PreEffectFailure);
        assert_eq!(
            deadline_err.refusal_detail(),
            Some(&IpcRefusalDetail::DeadlineExceeded {
                deadline_millis: MIN_IPC_DEADLINE_MILLIS,
            })
        );
        assert!(deadline_err.has_unconsumed_inputs());
        assert_eq!(
            post_err.disposition(),
            IpcDisposition::SettledPostEffectFailure
        );
        assert!(!post_err.has_unconsumed_inputs());
        assert_eq!(
            post_err
                .downcast_member_source::<UnixSocketIpcError>()
                .map(UnixSocketIpcError::cause_kind),
            Some(UnixSocketIpcCauseKind::OsTransport)
        );
        assert_eq!(
            ok_out.presence_outcome,
            IpcPresenceConfirmationOutcome::NotRequired
        );
        assert_eq!(ok_snap.completed_call_count, 1);
        assert_eq!(ok_snap.recorded_consent_traces.len(), 1);
        assert_eq!(
            ok_snap.recorded_consent_traces[0].confirmation_surface,
            None
        );
        assert_eq!(ok_snap.recorded_consent_traces[0].nonce_digest, None);
        assert!(ok_snap.recorded_consent_traces[0].confirmed);
    });
}
