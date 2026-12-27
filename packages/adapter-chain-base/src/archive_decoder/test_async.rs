//! Unit tests for four-slot asynchronous `recover_archive_envelope` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::sync::Arc;

use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteServiceState,
    build_clock_port_substitute,
};
use envelope_port::call::{
    EnvelopeCallDeps, EnvelopeCallInvocation, EnvelopeCallPayloadOverrides,
    build_envelope_call_payload,
};
use envelope_port::declaration::{
    EnvelopeIdentifier, EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation,
    EnvelopeStagePlanParams, RecipientUnwrapPlanParams, build_envelope_member_declaration,
};
use envelope_port::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
};
use envelope_port::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeUnwrapCallFuture, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeWrapCallFuture, EnvelopeWrapParams, EnvelopeWrapPayload, IEnvelopePort,
};
use protocol_products::credential_forms::CredentialForm;
use serde_json::json;

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail, BaseRpcTransportReason};
use crate::rpc_transport::{
    BaseRpcTransportConfigOverrides, BaseRpcTransportDepsOverrides, BaseRpcWireFault,
    BaseRpcWireResponseOverrides, ScriptedBaseRpcWireExchange, build_base_rpc_transport_config,
    build_base_rpc_transport_deps, build_base_rpc_wire_response,
};
use crate::settings::BaseEndpointRole;

use super::{
    BaseArchiveEnvelopeRecoveryDepsOverrides, BaseArchiveEnvelopeRecoveryParamsOverrides,
    BaseArchiveEnvelopeRecoveryPayloadOverrides, BaseArchiveEnvelopeSourceKind,
    BaseArchiveRawEventLogOverrides, BaseArchiveRawTransactionFrameOverrides,
    build_base_archive_envelope_recovery_deps, build_base_archive_envelope_recovery_params,
    build_base_archive_envelope_recovery_payload, build_base_archive_raw_event_log,
    build_base_archive_raw_transaction_frame, recover_archive_envelope,
};

struct StubRefusingEnvelopePort;

impl IEnvelopePort for StubRefusingEnvelopePort {
    fn generate_keys<'a>(
        &'a self,
        _params: EnvelopeGenerateKeysParams,
        _payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        Box::pin(ready(Err(EnvelopeError::new(
            EnvelopeInfallibleErrorParams::ValueRefusal {
                cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                    reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                        operation: EnvelopeOperation::GenerateKeys,
                    },
                },
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
        ))))
    }

    fn verify_pop<'a>(
        &'a self,
        _params: EnvelopeVerifyPopParams,
        _payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        Box::pin(ready(Err(EnvelopeError::new(
            EnvelopeInfallibleErrorParams::ValueRefusal {
                cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                    reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                        operation: EnvelopeOperation::VerifyPop,
                    },
                },
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
        ))))
    }

    fn wrap<'a>(
        &'a self,
        _params: EnvelopeWrapParams,
        _payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        Box::pin(ready(Err(EnvelopeError::new(
            EnvelopeInfallibleErrorParams::ValueRefusal {
                cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                    reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                        operation: EnvelopeOperation::Wrap,
                    },
                },
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
        ))))
    }

    fn unwrap<'a>(
        &'a self,
        _params: EnvelopeUnwrapParams,
        _payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        Box::pin(ready(Err(EnvelopeError::new(
            EnvelopeInfallibleErrorParams::ValueRefusal {
                cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                    reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                        operation: EnvelopeOperation::Unwrap,
                    },
                },
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
        ))))
    }
}

fn hex_encode_prefixed(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2).saturating_add(2));
    out.push_str("0x");
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Covers: CD-04, XA-01@v2, BRANCH-RECOVER-ENVELOPE-RPC-TRANSPORT-FAILURE
/// Contract: recover_archive_envelope propagates execute_base_json_rpc transport failures unchanged.
/// Arrange: ClockPortSubstitute and ScriptedBaseRpcWireExchange scripted to return ConnectionRefused on every attempt.
/// Act: await recover_archive_envelope.
/// Assert: resolves to Err(BaseChainErrorDetail::RpcTransport { endpoint_role: ArchiveHistory, .. }).
#[test]
fn recover_archive_envelope_propagates_rpc_transport_failure() {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(async {
            // Arrange
            let config =
                build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default());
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
                    declaration: Some(declaration),
                },
            );
            let clock_deps = build_call_clock_deps(
                BTreeMap::from([(ClockIdentifier::OsClock, member)]),
                CallClockDepsOverrides::default(),
            );
            let wire = ScriptedBaseRpcWireExchange::new(vec![
                Err(BaseRpcWireFault::ConnectionRefused),
                Err(BaseRpcWireFault::ConnectionRefused),
                Err(BaseRpcWireFault::ConnectionRefused),
                Err(BaseRpcWireFault::ConnectionRefused),
            ]);
            let rpc_deps = build_base_rpc_transport_deps(
                clock_deps,
                Box::new(wire),
                BaseRpcTransportDepsOverrides::default(),
            );
            let deps = build_base_archive_envelope_recovery_deps(
                rpc_deps,
                BaseArchiveEnvelopeRecoveryDepsOverrides::default(),
            );
            let params = build_base_archive_envelope_recovery_params(
                BaseArchiveEnvelopeRecoveryParamsOverrides::default(),
            );
            let payload = build_base_archive_envelope_recovery_payload(
                BaseArchiveEnvelopeRecoveryPayloadOverrides::default(),
            );

            // Act
            let outcome = recover_archive_envelope(&deps, params, payload).await;

            // Assert
            assert_eq!(
                outcome,
                Err(Box::new(BaseChainErrorDetail::RpcTransport {
                    endpoint_role: BaseEndpointRole::ArchiveHistory,
                    reason: BaseRpcTransportReason::RetryBudgetExhausted,
                    attempts_made: 4,
                    http_status_code: None,
                    json_rpc_code: None,
                })),
            );
        });
} // recover_archive_envelope_propagates_rpc_transport_failure

/// Covers: XA-01@v2, CD-04, BRANCH-RECOVER-ENVELOPE-RPC-JSON-OR-HEX-CORRUPTED
/// Contract: recover_archive_envelope returns EnvelopeEventMissing on null/empty results and CalldataFrameCorrupted on malformed hex or JSON.
/// Arrange: scripted JSON-RPC responses with null result and non-0x-prefixed input hex.
/// Act: await recover_archive_envelope on both responses.
/// Assert: null result returns EnvelopeEventMissing and bad hex returns CalldataFrameCorrupted.
#[test]
fn recover_archive_envelope_refuses_null_and_corrupted_hex_json() {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(async {
            // Arrange
            let config =
                build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default());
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
            let null_body =
                serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":null})).expect("json");
            let bad_hex_body = serde_json::to_vec(&json!({
                "jsonrpc":"2.0",
                "id":1,
                "result":{
                    "hash": hex_encode_prefixed(&[0xA1_u8; 32]),
                    "blockNumber": "0x10",
                    "blockHash": hex_encode_prefixed(&[0xB2_u8; 32]),
                    "to": hex_encode_prefixed(&[0xD1_u8; 20]),
                    "input": "deadbeef"
                }
            }))
            .expect("json");
            let cases = [
                (
                    "null_result",
                    null_body,
                    BaseArchiveRecoveryReason::EnvelopeEventMissing,
                ),
                (
                    "non_0x_hex",
                    bad_hex_body,
                    BaseArchiveRecoveryReason::CalldataFrameCorrupted,
                ),
            ];

            // Act & Assert
            for (_case_name, body, expected_reason) in cases {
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
                let wire = ScriptedBaseRpcWireExchange::new(vec![Ok(
                    build_base_rpc_wire_response(BaseRpcWireResponseOverrides {
                        body_bytes: Some(body),
                        ..Default::default()
                    }),
                )]);
                let rpc_deps = build_base_rpc_transport_deps(
                    clock_deps,
                    Box::new(wire),
                    BaseRpcTransportDepsOverrides::default(),
                );
                let deps = build_base_archive_envelope_recovery_deps(
                    rpc_deps,
                    BaseArchiveEnvelopeRecoveryDepsOverrides::default(),
                );
                let params = build_base_archive_envelope_recovery_params(
                    BaseArchiveEnvelopeRecoveryParamsOverrides::default(),
                );
                let payload = build_base_archive_envelope_recovery_payload(
                    BaseArchiveEnvelopeRecoveryPayloadOverrides::default(),
                );
                let outcome = recover_archive_envelope(&deps, params, payload).await;
                assert_eq!(
                    outcome,
                    Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                        reason: expected_reason,
                    })),
                );
            }
        });
} // recover_archive_envelope_refuses_null_and_corrupted_hex_json

/// Covers: CD-04, CR-04@v3, XA-01@v2, BRANCH-RECOVER-ENVELOPE-DECODE-OR-PORT-VALIDATION-REFUSED, BRANCH-RECOVER-ENVELOPE-SUCCESS
/// Contract: recover_archive_envelope decodes historical transaction calldata and event logs into RecoveredArchiveEnvelope, and surfaces EnvelopeError unchanged when optional envelope_port call fails.
/// Arrange: valid transaction JSON response, valid event-log JSON response, and a failing StubRefusingEnvelopePort wired in EnvelopeCallDeps.
/// Act: await recover_archive_envelope for calldata success, log success, and envelope-port refusal.
/// Assert: calldata and log paths return Ok(RecoveredArchiveEnvelope), and envelope-port refusal returns Err(BaseChainErrorDetail::Envelope(_)).
#[test]
fn recover_archive_envelope_succeeds_and_surfaces_envelope_port_errors() {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(async {
            // Arrange
            let config =
                build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default());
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
            let valid_frame = build_base_archive_raw_transaction_frame(
                BaseArchiveRawTransactionFrameOverrides::default(),
            );
            let tx_body = serde_json::to_vec(&json!({
                "jsonrpc":"2.0",
                "id":1,
                "result":{
                    "hash": hex_encode_prefixed(&valid_frame.tx_hash),
                    "blockNumber": "0xf4240",
                    "blockHash": hex_encode_prefixed(&valid_frame.block_hash),
                    "to": hex_encode_prefixed(&valid_frame.to_address),
                    "input": hex_encode_prefixed(&valid_frame.calldata_bytes)
                }
            }))
            .expect("tx json");
            let valid_log =
                build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides::default());
            let log_topics: Vec<String> = valid_log
                .topics
                .iter()
                .map(|t| hex_encode_prefixed(t))
                .collect();
            let log_body = serde_json::to_vec(&json!({
                "jsonrpc":"2.0",
                "id":1,
                "result":[{
                    "transactionHash": hex_encode_prefixed(&valid_log.tx_hash),
                    "blockNumber": "0xf4240",
                    "blockHash": hex_encode_prefixed(&valid_log.block_hash),
                    "logIndex": "0x0",
                    "address": hex_encode_prefixed(&valid_log.emitter_address),
                    "topics": log_topics,
                    "data": hex_encode_prefixed(&valid_log.data_bytes)
                }]
            }))
            .expect("log json");

            // Act — calldata success
            let tx_clock =
                build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                    declaration: Some(declaration.clone()),
                    initial_service_state: Some(ClockSubstituteServiceState::Operational),
                    auto_step_millis: Some(0_u64),
                    ..Default::default()
                });
            let tx_wire = ScriptedBaseRpcWireExchange::new(vec![Ok(build_base_rpc_wire_response(
                BaseRpcWireResponseOverrides {
                    body_bytes: Some(tx_body.clone()),
                    ..Default::default()
                },
            ))]);
            let tx_deps = build_base_archive_envelope_recovery_deps(
                build_base_rpc_transport_deps(
                    build_call_clock_deps(
                        BTreeMap::from([(
                            ClockIdentifier::OsClock,
                            build_wired_clock_member(
                                Box::new(tx_clock),
                                WiredClockMemberOverrides {
                                    declaration: Some(declaration.clone()),
                                },
                            ),
                        )]),
                        CallClockDepsOverrides::default(),
                    ),
                    Box::new(tx_wire),
                    BaseRpcTransportDepsOverrides::default(),
                ),
                BaseArchiveEnvelopeRecoveryDepsOverrides::default(),
            );
            let tx_ok = recover_archive_envelope(
                &tx_deps,
                build_base_archive_envelope_recovery_params(
                    BaseArchiveEnvelopeRecoveryParamsOverrides::default(),
                ),
                build_base_archive_envelope_recovery_payload(
                    BaseArchiveEnvelopeRecoveryPayloadOverrides::default(),
                ),
            )
            .await
            .expect("calldata recovery succeeds");

            // Act — event log success
            let log_clock =
                build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                    declaration: Some(declaration.clone()),
                    initial_service_state: Some(ClockSubstituteServiceState::Operational),
                    auto_step_millis: Some(0_u64),
                    ..Default::default()
                });
            let log_wire = ScriptedBaseRpcWireExchange::new(vec![Ok(
                build_base_rpc_wire_response(BaseRpcWireResponseOverrides {
                    body_bytes: Some(log_body),
                    ..Default::default()
                }),
            )]);
            let log_deps = build_base_archive_envelope_recovery_deps(
                build_base_rpc_transport_deps(
                    build_call_clock_deps(
                        BTreeMap::from([(
                            ClockIdentifier::OsClock,
                            build_wired_clock_member(
                                Box::new(log_clock),
                                WiredClockMemberOverrides {
                                    declaration: Some(declaration.clone()),
                                },
                            ),
                        )]),
                        CallClockDepsOverrides::default(),
                    ),
                    Box::new(log_wire),
                    BaseRpcTransportDepsOverrides::default(),
                ),
                BaseArchiveEnvelopeRecoveryDepsOverrides::default(),
            );
            let log_ok = recover_archive_envelope(
                &log_deps,
                build_base_archive_envelope_recovery_params(
                    BaseArchiveEnvelopeRecoveryParamsOverrides {
                        source_kind: Some(BaseArchiveEnvelopeSourceKind::EventLog),
                        ..Default::default()
                    },
                ),
                build_base_archive_envelope_recovery_payload(
                    BaseArchiveEnvelopeRecoveryPayloadOverrides::default(),
                ),
            )
            .await
            .expect("log recovery succeeds");

            // Act — envelope port call refusal
            let env_clock =
                build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                    declaration: Some(declaration.clone()),
                    initial_service_state: Some(ClockSubstituteServiceState::Operational),
                    auto_step_millis: Some(0_u64),
                    ..Default::default()
                });
            let env_wire = ScriptedBaseRpcWireExchange::new(vec![Ok(
                build_base_rpc_wire_response(BaseRpcWireResponseOverrides {
                    body_bytes: Some(tx_body),
                    ..Default::default()
                }),
            )]);
            let stub_env_port: Arc<dyn IEnvelopePort> = Arc::new(StubRefusingEnvelopePort);
            let env_deps = build_base_archive_envelope_recovery_deps(
                build_base_rpc_transport_deps(
                    build_call_clock_deps(
                        BTreeMap::from([(
                            ClockIdentifier::OsClock,
                            build_wired_clock_member(
                                Box::new(env_clock),
                                WiredClockMemberOverrides {
                                    declaration: Some(declaration),
                                },
                            ),
                        )]),
                        CallClockDepsOverrides::default(),
                    ),
                    Box::new(env_wire),
                    BaseRpcTransportDepsOverrides::default(),
                ),
                BaseArchiveEnvelopeRecoveryDepsOverrides {
                    envelope_call_deps: Some(Some(EnvelopeCallDeps {
                        members: BTreeMap::from([(
                            EnvelopeIdentifier::ElgamalBn254Arkworks,
                            stub_env_port,
                        )]),
                    })),
                    ..Default::default()
                },
            );
            let env_decl = build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::ElgamalBn254Arkworks),
                    ..Default::default()
                },
            );
            let env_plan = EnvelopeStagePlanParams::RecipientUnwrap(RecipientUnwrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBn254Asset,
            });
            let env_err = recover_archive_envelope(
                &env_deps,
                build_base_archive_envelope_recovery_params(
                    BaseArchiveEnvelopeRecoveryParamsOverrides {
                        envelope_member_declaration: Some(Some(env_decl)),
                        envelope_plan_params: Some(Some(env_plan)),
                        ..Default::default()
                    },
                ),
                build_base_archive_envelope_recovery_payload(
                    BaseArchiveEnvelopeRecoveryPayloadOverrides {
                        envelope_call_template: Some(Some(build_envelope_call_payload(
                            EnvelopeCallPayloadOverrides {
                                invocation: Some(EnvelopeCallInvocation::ResumeByKey),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            )
            .await;

            // Assert
            assert_eq!(
                tx_ok.source_kind(),
                BaseArchiveEnvelopeSourceKind::TransactionCalldata
            );
            assert_eq!(
                log_ok.source_kind(),
                BaseArchiveEnvelopeSourceKind::EventLog
            );
            assert_eq!(
                env_err,
                Err(Box::new(BaseChainErrorDetail::Envelope(
                    EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
                        cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                            reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                                operation: EnvelopeOperation::Unwrap,
                            },
                        },
                        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
                    }),
                ))),
            );
        });
} // recover_archive_envelope_succeeds_and_surfaces_envelope_port_errors
