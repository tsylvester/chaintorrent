//! `telemetry-capture` instrumentation tests verifying spans, closed identifiers, outcome/bound/deadline setting events, secret-free output, and zero duration fields (`RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcFrameFingerprintParams,
    IpcOperationIdentifier, IpcPrincipalAuthMechanism, IpcProductKeyedDigestParams,
    PresenceNonceKeyedDigestParams,
};
use ipc_port::port::{
    IIpcPort, IpcControlPrincipalBinding, IpcInput, IpcPortAuthorityBinding, IpcPortParams,
    IpcPortPayload, IpcPresenceEscalationBinding,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm};

use crate::settings::{NamedPipeIpcSettingsOverrides, build_named_pipe_ipc_settings};

use super::{
    NAMED_PIPE_ADAPTER_TRACING_TARGET, NamedPipeContractScenario,
    NamedPipeIpcAdapterConstructorParamsOverrides, SETTING_MAX_INBOUND_QUEUE_DEPTH,
    SETTING_MAX_PENDING_PRESENCE_NONCES, SETTING_PRESENCE_TTL_MILLIS,
    SETTING_REQUEST_DEADLINE_MILLIS, build_named_pipe_ipc_adapter,
    build_named_pipe_ipc_adapter_for_scenario, build_named_pipe_presence_nonce_issue_params,
    default_fingerprint_digest_key,
};

fn assert_no_duration_or_secret_leak(captured: &CapturedTelemetry) {
    let forbidden_fields = [
        "duration_micros",
        "duration_millis",
        "elapsed_millis",
        "elapsed_micros",
    ];
    for span in &captured.spans {
        for forbidden in forbidden_fields {
            assert!(
                span.field(forbidden).is_none(),
                "span must not carry duration field {forbidden}"
            );
        }
        for value in span.fields.values() {
            assert!(!value.contains("chaintorrent-ipc-call-fingerprint-key-01"));
        }
    }
    for event in &captured.events {
        for forbidden in forbidden_fields {
            assert!(
                event.field(forbidden).is_none(),
                "event must not carry duration field {forbidden}"
            );
        }
        for value in event.fields.values() {
            assert!(!value.contains("chaintorrent-ipc-call-fingerprint-key-01"));
        }
    }
}

/// Covers: RO-04, RO-05@v2, XA-01@v2, XA-02@v2, BRANCH-ISSUE-NONCE-SUCCESS, BRANCH-ISSUE-NONCE-PENDING-CAP-REACHED, BRANCH-INVOKE-QUEUE-OR-CONNECTION-OR-DEADLINE-BOUND, BRANCH-INVOKE-PRESENCE-GATE-REFUSALS, BRANCH-INVOKE-SUCCESS-CONFIRMED-PRESENCE
/// Contract: NamedPipeIpcAdapter emits direct tracing spans, structured outcome events, and setting-named bound/deadline/TTL warning events with zero measured duration fields and zero raw secrets.
/// Arrange: armed telemetry_capture::capture targeting NAMED_PIPE_ADAPTER_TRACING_TARGET and adapters covering Normal, InboundQueueSaturated, DeadlineExceeded, and pending-cap-1 postures.
/// Act: issue presence nonces (success + cap reached) and invoke confirmed presence, expired presence, saturated queue, and elapsed deadline calls on the armed thread.
/// Assert: captured spans and events contain expected span names, member_id="named_pipe", governing setting names, and zero duration or secret fields.
#[test]
fn telemetry_captures_invoke_and_issue_nonce_spans_outcomes_and_setting_bounds() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime builds");
    rt.block_on(async {
        let settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
            max_pending_presence_nonces: Some(Some(1)),
            ..Default::default()
        });
        let normal_adapter =
            build_named_pipe_ipc_adapter(NamedPipeIpcAdapterConstructorParamsOverrides {
                settings: Some(settings.clone()),
                ..Default::default()
            });
        let queue_adapter = build_named_pipe_ipc_adapter_for_scenario(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                settings: Some(settings.clone()),
                ..Default::default()
            },
            NamedPipeContractScenario::InboundQueueSaturated,
        );
        let deadline_adapter = build_named_pipe_ipc_adapter_for_scenario(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                settings: Some(settings.clone()),
                ..Default::default()
            },
            NamedPipeContractScenario::DeadlineExceeded,
        );

        let guard = arm(ArmCaptureParams {
            targets: vec![String::from(NAMED_PIPE_ADAPTER_TRACING_TARGET)],
            max_records: 64,
        });

        // Act
        // 1. Issue presence nonce (success) + second call hits max_pending_presence_nonces.
        let nonce_ok = normal_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                Default::default(),
            ))
            .await
            .expect("first nonce issues");
        let _ = normal_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                Default::default(),
            ))
            .await
            .expect_err("second nonce hits pending cap");

        // 2. Build confirmed presence call payload.
        let frame_bound = settings.frame_bound();
        let correlation_id = [0x31_u8; CORRELATION_ID_BYTE_LENGTH];
        let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id,
            stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_000,
        })
        .expect("key");
        let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
            }),
        })
        .expect("principal");
        let principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allows_local_presence_escalation: true,
        };
        let make_principal = || {
            IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
                form_descriptor: principal_form,
                view: IpcControlPrincipalView {
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    auth_mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                    principal: Some(principal.clone()),
                    auth_token: None,
                },
            })
            .expect("caller principal")
        };
        let inbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            requires_idempotency_key: true,
        };
        let outbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            requires_idempotency_key: true,
        };
        let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
            form_descriptor: inbound_form,
            view: IpcFrameEnvelopeView {
                direction: IpcFrameDirection::Inbound,
                operation: IpcOperationIdentifier::IdentityCreate,
                correlation_id,
                idempotency_key: Some(idempotency_key),
                payload_body: b"create".to_vec(),
            },
        })
        .expect("inbound frame");
        let digest_key = default_fingerprint_digest_key();
        let caller_principal = make_principal();
        let p_digest = caller_principal
            .keyed_digest(IpcProductKeyedDigestParams {
                secret: &digest_key,
                digest_key: digest_key.expose_secret_bytes(),
                context: &[],
            })
            .expect("p_digest");
        let n_digest = nonce_ok
            .keyed_digest(PresenceNonceKeyedDigestParams {
                digest_key: digest_key.expose_secret_bytes(),
                context: &[],
            })
            .expect("n_digest");
        let input_fingerprint = inbound_frame
            .input_fingerprint(IpcFrameFingerprintParams {
                digest_key: digest_key.expose_secret_bytes(),
                secret_digests: &[p_digest, n_digest],
            })
            .expect("fp");
        let declaration = normal_adapter.declaration().member_declaration().clone();
        let params = IpcPortParams {
            plan_params: settings.plan_parameters().clone(),
            authority_binding: IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                IpcPresenceEscalationBinding {
                    control_binding: IpcControlPrincipalBinding {
                        installing_principal: principal.clone(),
                        accepted_principal_forms: BTreeSet::from([principal_form]),
                        expected_token_secret_form: None,
                    },
                    accepted_presence_nonce_forms: declaration
                        .accepted_presence_nonce_forms()
                        .clone(),
                    emitted_presence_receipt_forms: declaration
                        .accepted_presence_receipt_forms()
                        .clone(),
                },
            ),
            accepted_inbound_frame_forms: BTreeSet::from([inbound_form]),
            emitted_outbound_frame_forms: BTreeSet::from([outbound_form]),
        };

        // 3. Expired presence timestamp emits SETTING_PRESENCE_TTL_MILLIS and recovers nonce intact.
        let expired_err = normal_adapter
            .invoke(
                params.clone(),
                IpcPortPayload {
                    idempotency_key,
                    input_fingerprint,
                    observed_at_unix_millis: 1_700_000_090_000,
                    input: IpcInput {
                        inbound_frame: inbound_frame.clone(),
                        caller_principal,
                        presence_nonce: Some(nonce_ok),
                    },
                },
            )
            .await
            .expect_err("expired nonce must fail");
        let recovered = expired_err.into_unconsumed_inputs();
        let recovered_principal = recovered.control_principal.expect("recovered principal");
        let recovered_nonce = recovered.presence_nonce.expect("recovered nonce");

        // 4. Valid confirmed presence call succeeds and evicts pending nonce.
        let _ = normal_adapter
            .invoke(
                params.clone(),
                IpcPortPayload {
                    idempotency_key,
                    input_fingerprint,
                    observed_at_unix_millis: 1_700_000_005_000,
                    input: IpcInput {
                        inbound_frame: inbound_frame.clone(),
                        caller_principal: recovered_principal,
                        presence_nonce: Some(recovered_nonce),
                    },
                },
            )
            .await
            .expect("confirmed presence call succeeds");

        // 5. Saturated queue and elapsed deadline emit their governing setting names.
        let _ = queue_adapter
            .invoke(
                params.clone(),
                IpcPortPayload {
                    idempotency_key,
                    input_fingerprint,
                    observed_at_unix_millis: 1_700_000_005_000,
                    input: IpcInput {
                        inbound_frame: inbound_frame.clone(),
                        caller_principal: make_principal(),
                        presence_nonce: None,
                    },
                },
            )
            .await
            .expect_err("saturated queue must fail");

        let _ = deadline_adapter
            .invoke(
                params,
                IpcPortPayload {
                    idempotency_key,
                    input_fingerprint,
                    observed_at_unix_millis: 1_700_000_005_000,
                    input: IpcInput {
                        inbound_frame,
                        caller_principal: make_principal(),
                        presence_nonce: None,
                    },
                },
            )
            .await
            .expect_err("deadline exceeded must fail");

        // Assert
        let captured = guard.finish();
        assert_no_duration_or_secret_leak(&captured);
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "issue_presence_nonce")
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "invoke" && s.field("member_id") == Some("named_pipe"))
        );
        let setting_events: BTreeSet<&str> = captured
            .events
            .iter()
            .filter_map(|e| e.field("setting"))
            .collect();
        assert!(setting_events.contains(SETTING_MAX_PENDING_PRESENCE_NONCES));
        assert!(setting_events.contains(SETTING_PRESENCE_TTL_MILLIS));
        assert!(setting_events.contains(SETTING_MAX_INBOUND_QUEUE_DEPTH));
        assert!(setting_events.contains(SETTING_REQUEST_DEADLINE_MILLIS));
    });
}
