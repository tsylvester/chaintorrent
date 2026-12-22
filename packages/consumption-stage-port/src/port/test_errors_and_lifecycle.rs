//! In-folder unit tests verifying family refusals, opaque member error downcasting, single-use move recovery, `HARD`-tier zeroization outcomes, and lifetime cancel safety for [`super`].

use std::error::Error;
use std::fmt;
use std::future::{Future, pending, ready};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    AttemptAuthorizationOutputOverrides, ConsumptionDecryptSingleUseInputs,
    ConsumptionOperationKind, ConsumptionStageIdentifier, ConsumptionStageInput,
    ConsumptionStageOutput, ConsumptionStagePayload, ConsumptionStagePayloadOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides, DecryptedPieceGroupOutputOverrides,
    DeviceAuthorizationStatus, EvaluateIntervalZeroizationInputOverrides,
    IntervalZeroizationOutput, MemoryOnlySingleUseDecryptSecretParamsOverrides,
    UnwrapAndDecryptGroupInputOverrides, build_attempt_authorization_output,
    build_consumption_stage_payload, build_consumption_stage_plan_params,
    build_decrypted_piece_group_output, build_evaluate_interval_zeroization_input,
    build_memory_only_single_use_decrypt_secret, build_unwrap_and_decrypt_group_input,
};
use crate::error::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageMemberErrorParamsOverrides, ConsumptionStageRefusalDetail,
    ConsumptionStageRefusalErrorParamsOverrides, PendingSettlementCeilingReportParamsOverrides,
    build_consumption_stage_member_error, build_consumption_stage_refusal_error,
    build_pending_settlement_ceiling_report,
};

use super::interface::{
    ConsumptionStageCallFuture, ConsumptionStageCallReturn, ConsumptionStagePortParams,
    IConsumptionStagePort,
};
use super::mock::{ConsumptionStagePortParamsOverrides, build_consumption_stage_port_params};

fn assert_send_value<T: Send>(_value: &T) {}

fn poll_once(mut fut: ConsumptionStageCallFuture<'_>) -> Poll<ConsumptionStageCallReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    Future::poll(fut.as_mut(), &mut cx)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StubMemberFailure {
    CapsuleCheckFailed,
    QuorumNodeDiverged,
}

impl fmt::Display for StubMemberFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapsuleCheckFailed => write!(f, "capsule_check_failed"),
            Self::QuorumNodeDiverged => write!(f, "quorum_node_diverged"),
        }
    }
}

impl Error for StubMemberFailure {}

struct ZeroizationPort;

impl IConsumptionStagePort for ZeroizationPort {
    fn invoke<'a>(
        &'a self,
        params: ConsumptionStagePortParams,
        payload: ConsumptionStagePayload,
    ) -> ConsumptionStageCallFuture<'a> {
        let output = match payload.input {
            ConsumptionStageInput::AuthorizeAttempt(_) => {
                ConsumptionStageOutput::AttemptAuthorization(build_attempt_authorization_output(
                    AttemptAuthorizationOutputOverrides::default(),
                ))
            }
            ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(_) => {
                ConsumptionStageOutput::DecryptedPieceGroup(build_decrypted_piece_group_output(
                    DecryptedPieceGroupOutputOverrides::default(),
                ))
            }
            ConsumptionStageInput::EvaluateIntervalZeroization(input) => {
                let stop_tier = params.plan_params.zeroization_policy().stop_attempts_tier();
                let destroy_tier = params
                    .plan_params
                    .zeroization_policy()
                    .destroy_decrypt_material_tier();
                let zeroization_output = match input.device_status {
                    DeviceAuthorizationStatus::RevokedPurgeRequired => {
                        IntervalZeroizationOutput::PurgedForRevokedDevice
                    }
                    DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow
                    | DeviceAuthorizationStatus::AssertionExceedsTauWallet
                    | DeviceAuthorizationStatus::AssertionMissing => {
                        match input.observed_transfer_out_tier {
                            Some(tier) if tier >= destroy_tier => {
                                IntervalZeroizationOutput::DestroyedAtHardTier
                            }
                            Some(tier) if tier >= stop_tier => {
                                IntervalZeroizationOutput::StoppedNewAttempts {
                                    retained_single_use_inputs: input.live_single_use_inputs,
                                }
                            }
                            Some(_) | None => IntervalZeroizationOutput::Continued {
                                retained_single_use_inputs: input.live_single_use_inputs,
                            },
                        }
                    }
                };
                ConsumptionStageOutput::IntervalZeroization(zeroization_output)
            }
        };
        Box::pin(ready(Ok(output)))
    }
}

struct FailingPort {
    failure: Option<StubMemberFailure>,
}

impl IConsumptionStagePort for FailingPort {
    fn invoke<'a>(
        &'a self,
        params: ConsumptionStagePortParams,
        payload: ConsumptionStagePayload,
    ) -> ConsumptionStageCallFuture<'a> {
        let unconsumed = match payload.input {
            ConsumptionStageInput::AuthorizeAttempt(_) => Vec::new(),
            ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(input) => {
                input.single_use_decrypt_inputs
            }
            ConsumptionStageInput::EvaluateIntervalZeroization(input) => {
                input.live_single_use_inputs
            }
        };
        let err = match self.failure {
            Some(StubMemberFailure::CapsuleCheckFailed) => build_consumption_stage_member_error(
                Box::new(StubMemberFailure::CapsuleCheckFailed),
                ConsumptionStageMemberErrorParamsOverrides {
                    disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
                    operation: Some(params.plan_params.operation()),
                    failed_capability: Some(ConsumptionFailedCapability::CapsuleDecapsulation),
                    recovery_action: Some(
                        ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar,
                    ),
                    unconsumed_single_use_inputs: Some(unconsumed),
                },
            ),
            Some(StubMemberFailure::QuorumNodeDiverged) => build_consumption_stage_member_error(
                Box::new(StubMemberFailure::QuorumNodeDiverged),
                ConsumptionStageMemberErrorParamsOverrides {
                    disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
                    operation: Some(params.plan_params.operation()),
                    failed_capability: Some(ConsumptionFailedCapability::QuorumAuthorization),
                    recovery_action: Some(ConsumptionRecoveryAction::RefreshQuorumStateView),
                    unconsumed_single_use_inputs: Some(unconsumed),
                },
            ),
            None => {
                build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
                    disposition: Some(ConsumptionStageDisposition::ValueRefusal),
                    operation: Some(params.plan_params.operation()),
                    failed_capability: Some(ConsumptionFailedCapability::QuorumAuthorization),
                    recovery_action: Some(ConsumptionRecoveryAction::RetryWithBoundedBackoff),
                    detail: Some(
                        ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted {
                            ceiling_report: build_pending_settlement_ceiling_report(
                                PendingSettlementCeilingReportParamsOverrides::default(),
                            ),
                        },
                    ),
                    unconsumed_single_use_inputs: Some(unconsumed),
                })
            }
        };
        Box::pin(ready(Err(err)))
    }
}

struct BorrowedPendingPort {
    member_id: ConsumptionStageIdentifier,
}

impl IConsumptionStagePort for BorrowedPendingPort {
    fn invoke<'a>(
        &'a self,
        params: ConsumptionStagePortParams,
        payload: ConsumptionStagePayload,
    ) -> ConsumptionStageCallFuture<'a> {
        Box::pin(async move {
            let _borrowed_member = &self.member_id;
            let _operation = params.plan_params.operation();
            let _held_payload = payload;
            pending::<ConsumptionStageCallReturn>().await
        })
    }
}

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-04, CR-07, CR-08, XA-06, XA-10
/// Contract: IConsumptionStagePort::invoke returns ConsumptionStageError directly on family ValueRefusal and opaque-source PreEffectFailure with whole-error equality, unchanged downcastable member sources, secret-free diagnostics, and by-move single-use recovery.
/// Arrange: FailingPort instances returning PendingSettlementRetryExhausted ValueRefusal on AuthorizeAttempt, QuorumNodeDiverged PreEffectFailure on AuthorizeAttempt, and CapsuleCheckFailed PreEffectFailure on UnwrapCredentialAndDecryptGroup carrying a MemoryOnly secret canary single-use input.
/// Act: invoke all three Arc<dyn IConsumptionStagePort> instances, poll once, format Debug/Display, compare whole errors, inspect disposition/operation/capability/recovery action, downcast downcast_member_source()/member_source()/Error::source(), and extract single-use inputs via into_unconsumed_single_use_inputs().
/// Assert: every error equals its expected ConsumptionStageError and reports exact disposition/operation/capability/recovery action, refusal reports no member source and empty unconsumed inputs, member errors downcast downcast_member_source()/member_source()/Error::source() to the exact StubMemberFailure variant, capsule failure omits the secret canary from Debug/Display, and capsule failure returns the exact single-use input by move while AuthorizeAttempt errors return empty unconsumed inputs.
#[test]
fn port_invoke_surfaces_family_refusals_and_member_errors_with_opaque_source_and_single_use_recovery()
 {
    // Arrange
    let refusal_port: Arc<dyn IConsumptionStagePort> = Arc::new(FailingPort { failure: None });
    let quorum_port: Arc<dyn IConsumptionStagePort> = Arc::new(FailingPort {
        failure: Some(StubMemberFailure::QuorumNodeDiverged),
    });
    let capsule_port: Arc<dyn IConsumptionStagePort> = Arc::new(FailingPort {
        failure: Some(StubMemberFailure::CapsuleCheckFailed),
    });

    let auth_params = build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                ..Default::default()
            },
        )),
    });
    let auth_payload_refusal =
        build_consumption_stage_payload(ConsumptionStagePayloadOverrides::default());
    let auth_payload_quorum =
        build_consumption_stage_payload(ConsumptionStagePayloadOverrides::default());
    let expected_refusal =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::ValueRefusal),
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            failed_capability: Some(ConsumptionFailedCapability::QuorumAuthorization),
            recovery_action: Some(ConsumptionRecoveryAction::RetryWithBoundedBackoff),
            detail: Some(
                ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted {
                    ceiling_report: build_pending_settlement_ceiling_report(
                        PendingSettlementCeilingReportParamsOverrides::default(),
                    ),
                },
            ),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
    let expected_quorum_err = build_consumption_stage_member_error(
        Box::new(StubMemberFailure::QuorumNodeDiverged),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            failed_capability: Some(ConsumptionFailedCapability::QuorumAuthorization),
            recovery_action: Some(ConsumptionRecoveryAction::RefreshQuorumStateView),
            unconsumed_single_use_inputs: Some(Vec::new()),
        },
    );

    let raw_canary = *b"SECRET_UNIT_PORT_CANARY_32_BYTES";
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: raw_canary.len(),
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let payload_single_use_inputs = vec![ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(raw_canary.to_vec()),
                            },
                        ))),
                    },
                )),
            },
        ),
    )];
    let expected_capsule_single_use_inputs =
        vec![ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(raw_canary.to_vec()),
                                },
                            ))),
                        },
                    )),
                },
            ),
        )];
    let expected_recovered = vec![ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(raw_canary.to_vec()),
                            },
                        ))),
                    },
                )),
            },
        ),
    )];
    let decrypt_params =
        build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides::default());
    let decrypt_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides {
                    single_use_decrypt_inputs: Some(payload_single_use_inputs),
                    ..Default::default()
                },
            )),
        )),
    });
    let expected_capsule_err = build_consumption_stage_member_error(
        Box::new(StubMemberFailure::CapsuleCheckFailed),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            failed_capability: Some(ConsumptionFailedCapability::CapsuleDecapsulation),
            recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
            unconsumed_single_use_inputs: Some(expected_capsule_single_use_inputs),
        },
    );

    // Act
    let refusal_outcome = poll_once(refusal_port.invoke(auth_params.clone(), auth_payload_refusal));
    let quorum_outcome = poll_once(quorum_port.invoke(auth_params, auth_payload_quorum));
    let capsule_outcome = poll_once(capsule_port.invoke(decrypt_params, decrypt_payload));

    // Assert
    match refusal_outcome {
        Poll::Ready(Err(err)) => {
            assert_eq!(err, expected_refusal);
            assert_eq!(err.disposition(), ConsumptionStageDisposition::ValueRefusal);
            assert_eq!(err.operation(), ConsumptionOperationKind::AuthorizeAttempt);
            assert_eq!(
                err.failed_capability(),
                ConsumptionFailedCapability::QuorumAuthorization
            );
            assert_eq!(
                err.recovery_action(),
                ConsumptionRecoveryAction::RetryWithBoundedBackoff
            );
            assert!(!err.has_member_source());
            assert!(err.into_unconsumed_single_use_inputs().is_empty());
        }
        Poll::Ready(Ok(_)) => assert_eq!("ready_ok", "ready_err"),
        Poll::Pending => assert_eq!("pending", "ready_err"),
    }

    match quorum_outcome {
        Poll::Ready(Err(err)) => {
            assert_eq!(err, expected_quorum_err);
            assert_eq!(
                err.disposition(),
                ConsumptionStageDisposition::PreEffectFailure
            );
            assert_eq!(err.operation(), ConsumptionOperationKind::AuthorizeAttempt);
            assert_eq!(
                err.failed_capability(),
                ConsumptionFailedCapability::QuorumAuthorization
            );
            assert_eq!(
                err.recovery_action(),
                ConsumptionRecoveryAction::RefreshQuorumStateView
            );
            assert_eq!(
                err.downcast_member_source::<StubMemberFailure>(),
                Some(&StubMemberFailure::QuorumNodeDiverged)
            );
            assert_eq!(
                err.member_source()
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::QuorumNodeDiverged)
            );
            assert_eq!(
                err.source()
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::QuorumNodeDiverged)
            );
            assert!(err.into_unconsumed_single_use_inputs().is_empty());
        }
        Poll::Ready(Ok(_)) => assert_eq!("ready_ok", "ready_err"),
        Poll::Pending => assert_eq!("pending", "ready_err"),
    }

    match capsule_outcome {
        Poll::Ready(Err(err)) => {
            let debug_text = format!("{err:?}");
            let display_text = format!("{err}");
            assert_eq!(err, expected_capsule_err);
            assert_eq!(
                err.disposition(),
                ConsumptionStageDisposition::PreEffectFailure
            );
            assert_eq!(
                err.operation(),
                ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
            );
            assert_eq!(
                err.failed_capability(),
                ConsumptionFailedCapability::CapsuleDecapsulation
            );
            assert_eq!(
                err.recovery_action(),
                ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar
            );
            assert_eq!(
                err.downcast_member_source::<StubMemberFailure>(),
                Some(&StubMemberFailure::CapsuleCheckFailed)
            );
            assert_eq!(
                err.member_source()
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::CapsuleCheckFailed)
            );
            assert_eq!(
                err.source()
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::CapsuleCheckFailed)
            );
            assert!(!debug_text.contains("SECRET_UNIT_PORT_CANARY"));
            assert!(!display_text.contains("SECRET_UNIT_PORT_CANARY"));
            let recovered = err.into_unconsumed_single_use_inputs();
            assert_eq!(recovered, expected_recovered);
        }
        Poll::Ready(Ok(_)) => assert_eq!("ready_ok", "ready_err"),
        Poll::Pending => assert_eq!("pending", "ready_err"),
    }
} // port_invoke_surfaces_family_refusals_and_member_errors_with_opaque_source_and_single_use_recovery

/// Covers: EC-04, EC-08, CR-07
/// Contract: IConsumptionStagePort::invoke distinguishes StoppedNewAttempts (retaining live decrypt material until HARD), DestroyedAtHardTier (dropping decrypt material at HARD), and PurgedForRevokedDevice (purging on revoked device).
/// Arrange: ZeroizationPort behind &dyn IConsumptionStagePort and EvaluateIntervalZeroization payloads for Soft transfer, Hard transfer, and RevokedPurgeRequired device status.
/// Act: invoke the port for all three interval-zeroization transitions and poll each returned future once.
/// Assert: Soft transfer yields StoppedNewAttempts with the exact single-use input retained by move, Hard transfer yields DestroyedAtHardTier, and revoked device yields PurgedForRevokedDevice.
#[test]
fn port_invoke_enforces_hard_tier_zeroization_and_revoked_device_purge_outcomes() {
    // Arrange
    let port: &dyn IConsumptionStagePort = &ZeroizationPort;
    let params = build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
                ..Default::default()
            },
        )),
    });
    let expected_retained = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
        ),
    );
    let soft_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::EvaluateIntervalZeroization(
            Box::new(build_evaluate_interval_zeroization_input(
                EvaluateIntervalZeroizationInputOverrides {
                    observed_transfer_out_tier: Some(Some(SettlementTierIdentifier::Soft)),
                    device_status: Some(DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow),
                    ..Default::default()
                },
            )),
        )),
    });
    let hard_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::EvaluateIntervalZeroization(
            Box::new(build_evaluate_interval_zeroization_input(
                EvaluateIntervalZeroizationInputOverrides {
                    observed_transfer_out_tier: Some(Some(SettlementTierIdentifier::Hard)),
                    device_status: Some(DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow),
                    ..Default::default()
                },
            )),
        )),
    });
    let revoked_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::EvaluateIntervalZeroization(
            Box::new(build_evaluate_interval_zeroization_input(
                EvaluateIntervalZeroizationInputOverrides {
                    observed_transfer_out_tier: Some(None),
                    device_status: Some(DeviceAuthorizationStatus::RevokedPurgeRequired),
                    ..Default::default()
                },
            )),
        )),
    });

    // Act
    let soft_outcome = poll_once(port.invoke(params.clone(), soft_payload));
    let hard_outcome = poll_once(port.invoke(params.clone(), hard_payload));
    let revoked_outcome = poll_once(port.invoke(params, revoked_payload));

    // Assert
    assert_eq!(
        soft_outcome,
        Poll::Ready(Ok(ConsumptionStageOutput::IntervalZeroization(
            IntervalZeroizationOutput::StoppedNewAttempts {
                retained_single_use_inputs: vec![expected_retained],
            }
        )))
    );
    assert_eq!(
        hard_outcome,
        Poll::Ready(Ok(ConsumptionStageOutput::IntervalZeroization(
            IntervalZeroizationOutput::DestroyedAtHardTier
        )))
    );
    assert_eq!(
        revoked_outcome,
        Poll::Ready(Ok(ConsumptionStageOutput::IntervalZeroization(
            IntervalZeroizationOutput::PurgedForRevokedDevice
        )))
    );
} // port_invoke_enforces_hard_tier_zeroization_and_revoked_device_purge_outcomes

/// Covers: EC-08, CR-07
/// Contract: ConsumptionStageCallFuture<'a> ties its lifetime to &'a self, remains Send while borrowing self and holding move-only MemoryOnly decrypt inputs, returns Poll::Pending while in flight, and cancels cleanly on drop.
/// Arrange: a stack-owned BorrowedPendingPort coerced to &dyn IConsumptionStagePort with valid ConsumptionStagePortParams and an UnwrapCredentialAndDecryptGroup payload carrying move-only decrypt inputs.
/// Act: invoke through &dyn IConsumptionStagePort, verify Send, poll once, drop the pending future before completion, and read the stack-owned port afterward.
/// Assert: poll returns Poll::Pending and the stack-owned port remains usable after dropping the canceled future without panic or residual state.
#[test]
fn port_future_borrows_self_across_lifetime_and_cancels_cleanly_on_drop() {
    // Arrange
    let owned_port = BorrowedPendingPort {
        member_id: ConsumptionStageIdentifier::ReadPath,
    };
    let dyn_port: &dyn IConsumptionStagePort = &owned_port;
    let params =
        build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides::default());
    let payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides::default(),
            )),
        )),
    });

    // Act
    let mut fut = dyn_port.invoke(params, payload);
    assert_send_value(&fut);
    let mut cx = Context::from_waker(Waker::noop());
    let poll_result = Future::poll(fut.as_mut(), &mut cx);
    drop(fut);
    let member_after_drop = owned_port.member_id;

    // Assert
    assert!(matches!(poll_result, Poll::Pending));
    assert_eq!(member_after_drop, ConsumptionStageIdentifier::ReadPath);
} // port_future_borrows_self_across_lifetime_and_cancels_cleanly_on_drop
