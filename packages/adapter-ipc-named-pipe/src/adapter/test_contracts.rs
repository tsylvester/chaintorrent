//! Reusable `ipc-port` producer, consumer, and port contract runner tests plus Win32 named-pipe security-posture failure tests for [`super::NamedPipeIpcAdapter`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use ipc_port::call::{
    IpcCallDeps, IpcContractFixturePayload, IpcContractRunnerParams, IpcPortMemberMap,
    SharedIpcPort, run_ipc_consumer_contract, run_ipc_producer_contract,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcFrameFingerprintParams, IpcIdentifier,
    IpcOperationIdentifier, IpcPrincipalAuthMechanism, IpcProductKeyedDigestParams,
    PresenceNonceKeyedDigestParams,
};
use ipc_port::error::IpcDisposition;
use ipc_port::port::{
    IIpcPort, IpcControlPrincipalBinding, IpcInput, IpcPortAuthorityBinding, IpcPortParams,
    IpcPortPayload, IpcPresenceEscalationBinding,
};
use ipc_port::port_substitute::{
    IpcPortContractDeps, IpcSubstituteServiceState, run_ipc_port_contract,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};

use crate::error::{NamedPipeErrorKind, NamedPipeIpcError};
use crate::settings::{NamedPipeIpcSettingsOverrides, build_named_pipe_ipc_settings};

use super::{
    NamedPipeContractScenario, NamedPipeIpcAdapterConstructorParamsOverrides,
    build_named_pipe_ipc_adapter, build_named_pipe_ipc_adapter_for_scenario,
    build_named_pipe_presence_nonce_issue_params, default_control_auth_tokens_for_settings,
    default_fingerprint_digest_key,
};

fn build_contract_fixture(
    settings: &crate::settings::NamedPipeIpcSettings,
) -> IpcContractFixturePayload {
    let installing_evm_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("EVM installing principal constructs");
    let installing_pq_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("PQ installing principal constructs");
    IpcContractFixturePayload {
        installing_evm_principal,
        installing_pq_principal,
        control_auth_tokens: default_control_auth_tokens_for_settings(settings),
        fingerprint_digest_key: default_fingerprint_digest_key(),
        observed_at_unix_millis: 1_700_000_005_000,
    }
}

fn scenario_for_service_state(state: IpcSubstituteServiceState) -> NamedPipeContractScenario {
    match state {
        IpcSubstituteServiceState::Normal => NamedPipeContractScenario::Normal,
        IpcSubstituteServiceState::InboundQueueSaturated => {
            NamedPipeContractScenario::InboundQueueSaturated
        }
        IpcSubstituteServiceState::DeadlineExceeded => NamedPipeContractScenario::DeadlineExceeded,
        IpcSubstituteServiceState::PeerCredentialsRejected => {
            NamedPipeContractScenario::PeerCredentialsRejected
        }
        IpcSubstituteServiceState::PresencePromptRejected => {
            NamedPipeContractScenario::PresencePromptRejected
        }
        IpcSubstituteServiceState::PreEffectTransportFault => {
            NamedPipeContractScenario::PreEffectTransportFault
        }
        IpcSubstituteServiceState::PostCustodyTransportFault => {
            NamedPipeContractScenario::PostCustodyTransportFault
        }
    }
}

/// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-INVOKE-ZERO-OBSERVED-TIMESTAMP, BRANCH-INVOKE-QUEUE-OR-CONNECTION-OR-DEADLINE-BOUND, BRANCH-INVOKE-TRANSPORT-OR-WIN32-SECURITY-FAILURE, BRANCH-INVOKE-PRE-PARSE-INBOUND-BOUND-EXCEEDED, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-AND-RECEIPT-DECODE-REFUSAL, BRANCH-INVOKE-AUTHORITY-AUTH-AND-FINGERPRINT-REFUSAL, BRANCH-INVOKE-PRESENCE-GATE-REFUSALS, BRANCH-INVOKE-SUCCESS-NON-PRESENCE, BRANCH-INVOKE-SUCCESS-CONFIRMED-PRESENCE
/// Contract: NamedPipeIpcAdapter satisfies run_ipc_producer_contract, run_ipc_consumer_contract, and run_ipc_port_contract across all IpcSubstituteServiceState scenarios for both OsPeerCredentials and UserOnlyTokenFile settings.
/// Arrange: OsPeerCredentials and UserOnlyTokenFile NamedPipeIpcSettings and scenario-wired NamedPipeIpcAdapter handles.
/// Act: execute run_ipc_producer_contract, run_ipc_consumer_contract, and run_ipc_port_contract.
/// Assert: all three reusable ipc-port contract runners return Ok with non-zero verified counts for IpcIdentifier::NamedPipe.
#[test]
fn named_pipe_adapter_passes_ipc_producer_consumer_and_port_contracts() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime builds");
    rt.block_on(async {
        for mechanism in [
            IpcPrincipalAuthMechanism::OsPeerCredentials,
            IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        ] {
            let settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
                control_auth_mechanism: Some(mechanism),
                ..Default::default()
            });
            let adapter =
                build_named_pipe_ipc_adapter(NamedPipeIpcAdapterConstructorParamsOverrides {
                    settings: Some(settings.clone()),
                    ..Default::default()
                });
            let declaration = adapter.declaration().member_declaration().clone();
            let mut members = IpcPortMemberMap::new();
            let _ = members.insert(IpcIdentifier::NamedPipe, Arc::new(adapter));
            let call_deps = IpcCallDeps { members };
            let runner_params = IpcContractRunnerParams {
                declaration: declaration.clone(),
                seed: 0x919E_C047_0001_u64,
                sample_count_per_form: 2,
            };
            let fixture = build_contract_fixture(&settings);

            // Act
            let producer =
                run_ipc_producer_contract(&call_deps, runner_params.clone(), fixture.clone())
                    .await
                    .expect("NamedPipeIpcAdapter passes ipc-port producer contract");
            let consumer =
                run_ipc_consumer_contract(&call_deps, runner_params.clone(), fixture.clone())
                    .await
                    .expect("NamedPipeIpcAdapter passes ipc-port consumer contract");

            // Assert
            assert_eq!(producer.member_id, IpcIdentifier::NamedPipe);
            assert!(producer.verified_samples >= 1);
            assert_eq!(consumer.member_id, IpcIdentifier::NamedPipe);
            assert!(consumer.verified_value_refusals_with_recovery >= 1);

            let mut scenarios = BTreeMap::new();
            for state in IpcSubstituteServiceState::ALL {
                let scenario = scenario_for_service_state(state);
                let scenario_adapter: SharedIpcPort =
                    Arc::new(build_named_pipe_ipc_adapter_for_scenario(
                        NamedPipeIpcAdapterConstructorParamsOverrides {
                            settings: Some(settings.clone()),
                            ..Default::default()
                        },
                        scenario,
                    ));
                let mut state_members = IpcPortMemberMap::new();
                let _ = state_members.insert(IpcIdentifier::NamedPipe, scenario_adapter);
                let _ = scenarios.insert(
                    state,
                    IpcCallDeps {
                        members: state_members,
                    },
                );
            }
            let port_deps = IpcPortContractDeps { scenarios };
            let port_report = run_ipc_port_contract(&port_deps, runner_params, fixture)
                .await
                .expect("NamedPipeIpcAdapter passes ipc-port port contract");
            assert_eq!(port_report.member_id, IpcIdentifier::NamedPipe);
            assert!(port_report.verified_outer_edge_refusals >= 1);
            assert!(port_report.verified_presence_state_transitions >= 1);
        }
    });
}

/// Covers: XA-02@v2, XA-04, XA-09@v2, BRANCH-INVOKE-TRANSPORT-OR-WIN32-SECURITY-FAILURE
/// Contract: RemoteClientRejected, FirstInstanceSquattingDetected, and TokenFileAccessViolation scenarios confine Win32 security failures into downcast-recoverable NamedPipeIpcError and return move-only inputs intact.
/// Arrange: adapters constructed in RemoteClientRejected, FirstInstanceSquattingDetected, and TokenFileAccessViolation scenarios with a valid IdentityCreate payload.
/// Act: invoke each scenario adapter via IIpcPort::invoke and downcast the member source.
/// Assert: each scenario returns the exact NamedPipeErrorKind and recovers both caller_principal and presence_nonce by move.
#[test]
fn named_pipe_win32_security_scenarios_confine_errors_and_recover_inputs() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime builds");
    rt.block_on(async {
        let scenarios = [
            (
                NamedPipeContractScenario::RemoteClientRejected,
                IpcDisposition::ValueRefusal,
                NamedPipeErrorKind::RemoteClientRejected,
            ),
            (
                NamedPipeContractScenario::FirstInstanceSquattingDetected,
                IpcDisposition::PreEffectFailure,
                NamedPipeErrorKind::FirstInstanceSquattingDetected,
            ),
            (
                NamedPipeContractScenario::TokenFileAccessViolation,
                IpcDisposition::ValueRefusal,
                NamedPipeErrorKind::TokenFileAccessOrPermissionViolation,
            ),
        ];

        for (scenario, expected_disp, expected_kind) in scenarios {
            let adapter = build_named_pipe_ipc_adapter_for_scenario(
                NamedPipeIpcAdapterConstructorParamsOverrides::default(),
                scenario,
            );
            let settings = adapter.settings().clone();
            let declaration = adapter.declaration().member_declaration().clone();
            let frame_bound = settings.frame_bound();
            let correlation_id = [0x31_u8; CORRELATION_ID_BYTE_LENGTH];
            let idempotency_key =
                StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    correlation_id,
                    stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                    issued_at_unix_millis: 1_700_000_000_000,
                })
                .expect("idempotency key constructs");
            let nonce = adapter
                .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                    Default::default(),
                ))
                .await
                .expect("presence nonce issues");
            let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
            .expect("principal constructs");
            let principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                allows_local_presence_escalation: true,
            };
            let caller_principal =
                IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
                    form_descriptor: principal_form,
                    view: IpcControlPrincipalView {
                        authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                        auth_mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                        principal: Some(principal.clone()),
                        auth_token: None,
                    },
                })
                .expect("caller principal constructs");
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
            let inbound_frame =
                IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
                    form_descriptor: inbound_form,
                    view: IpcFrameEnvelopeView {
                        direction: IpcFrameDirection::Inbound,
                        operation: IpcOperationIdentifier::IdentityCreate,
                        correlation_id,
                        idempotency_key: Some(idempotency_key),
                        payload_body: b"create".to_vec(),
                    },
                })
                .expect("inbound frame constructs");
            let digest_key = default_fingerprint_digest_key();
            let p_digest = caller_principal
                .keyed_digest(IpcProductKeyedDigestParams {
                    secret: &digest_key,
                    digest_key: digest_key.expose_secret_bytes(),
                    context: &[],
                })
                .expect("principal digest");
            let n_digest = nonce
                .keyed_digest(PresenceNonceKeyedDigestParams {
                    digest_key: digest_key.expose_secret_bytes(),
                    context: &[],
                })
                .expect("nonce digest");
            let input_fingerprint = inbound_frame
                .input_fingerprint(IpcFrameFingerprintParams {
                    digest_key: digest_key.expose_secret_bytes(),
                    secret_digests: &[p_digest, n_digest],
                })
                .expect("fingerprint");

            let params = IpcPortParams {
                plan_params: settings.plan_parameters().clone(),
                authority_binding: IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                    IpcPresenceEscalationBinding {
                        control_binding: IpcControlPrincipalBinding {
                            installing_principal: principal,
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
            let payload = IpcPortPayload {
                idempotency_key,
                input_fingerprint,
                observed_at_unix_millis: 1_700_000_005_000,
                input: IpcInput {
                    inbound_frame,
                    caller_principal,
                    presence_nonce: Some(nonce),
                },
            };

            // Act
            let err = adapter
                .invoke(params, payload)
                .await
                .expect_err("Win32 security scenario must fail");

            // Assert
            assert_eq!(err.disposition(), expected_disp);
            let downcast = err
                .downcast_member_source::<NamedPipeIpcError>()
                .expect("downcasts to NamedPipeIpcError");
            assert_eq!(downcast.kind(), expected_kind);
            let recovered = err.into_unconsumed_inputs();
            assert!(recovered.control_principal.is_some());
            assert!(recovered.presence_nonce.is_some());
        }
    });
}
