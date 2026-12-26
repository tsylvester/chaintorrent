//! Unit tests covering pre-dispatch member lookup, execution-scope refusal, and port-error propagation branches of [`super::call_redirect`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};

use crate::declaration::{
    RedirectConsentInput, RedirectDeclarationError, RedirectExecutionPayloadOverrides,
    RedirectIdentifier, RedirectInputOverrides, RedirectInvocationEnvelope,
    RedirectMemberDeclarationParamsOverrides, RedirectOperationKind,
    RedirectStagePlanParamsOverrides, build_redirect_execution_payload, build_redirect_input,
    build_redirect_member_declaration, build_redirect_stage_plan_params,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPostCustodyMemberErrorParams, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
    RedirectReplayDisposition, RedirectReplayedFailureParams, SampleRedirectMemberError,
    SampleRedirectMemberErrorOverrides, build_sample_redirect_member_error,
};

use super::call_redirect;
use super::mock::{
    RedirectCallDepsOverrides, RedirectCallParamsOverrides, build_redirect_call_deps,
    build_redirect_call_params,
};
use super::test_harness::{TestPortBehavior, TestRedirectPort, poll_ready};

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_redirect fails closed ahead of port invocation with PreEffectFailure and UnselectedIdentifier across Fresh and ResumeByKey envelopes, returning any unconsumed SingleUseWrapper intact by move.
/// Arrange: an empty RedirectCallDeps member map, default Npm RedirectCallParams, a Fresh payload carrying a 32-byte PresenceConfirmationNonce SingleUseWrapper, a ResumeByKey payload, and whole expected RedirectError values.
/// Act: invoke call_redirect for both Fresh and ResumeByKey payloads.
/// Assert: the unused port records zero invocations, both errors equal their whole expected RedirectError values, Fresh recovers the identical SingleUseWrapper via into_unconsumed_single_use, and ResumeByKey recovers None.
#[test]
fn call_redirect_refuses_unselected_identifier_and_recovers_single_use() -> Result<(), String> {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let unused_port = TestRedirectPort::new_arc(declaration, TestPortBehavior::Conformant);
    let empty_deps = build_redirect_call_deps(
        unused_port.clone(),
        RedirectCallDepsOverrides {
            members: Some(BTreeMap::new()),
        },
    );
    let params = build_redirect_call_params(RedirectCallParamsOverrides::default());
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let expected_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_form),
            material: Some(SingleUseMaterial::Public(vec![0x42_u8; 32])),
        });
    let expected_fresh_err =
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            detail: RedirectLiveRefusalDetail::UnselectedIdentifier {
                identifier: RedirectIdentifier::Npm,
            },
            unconsumed_single_use: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x42_u8; 32])),
                },
            )),
        });
    let expected_resume_err =
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            detail: RedirectLiveRefusalDetail::UnselectedIdentifier {
                identifier: RedirectIdentifier::Npm,
            },
            unconsumed_single_use: None,
        });
    let fresh_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0x42_u8; 32])),
                        },
                    ),
                }),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let resume_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_err = match poll_ready(call_redirect(&empty_deps, params, fresh_payload))? {
        Ok(output) => return Err(format!("expected Err on unselected Fresh, got {output:?}")),
        Err(err) => err,
    };
    let resume_err = match poll_ready(call_redirect(&empty_deps, params, resume_payload))? {
        Ok(output) => return Err(format!("expected Err on unselected Resume, got {output:?}")),
        Err(err) => err,
    };

    // Assert
    assert_eq!(unused_port.invoke_count(), 0);
    assert_eq!(fresh_err, expected_fresh_err);
    assert_eq!(fresh_err.into_unconsumed_single_use(), Some(expected_nonce));
    assert_eq!(resume_err, expected_resume_err);
    assert_eq!(resume_err.into_unconsumed_single_use(), None);
    Ok(())
} // call_redirect_refuses_unselected_identifier_and_recovers_single_use

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-DISALLOWED-EXECUTION-SCOPE@v3
/// Contract: call_redirect rejects incompatible execution-key scopes ahead of IRedirectPort::invoke with ValueRefusal, ExecutionIdempotencyScope ReceiptFormRefusal carrying ExecutionScopeDisallowedForOperation, and intact SingleUseWrapper recovery.
/// Arrange: a registered conformant port and a five-case table covering every disallowed (RedirectOperationKind, ExecutionIdempotencyScopeKind) pair with a Fresh PresenceConfirmed payload and whole expected RedirectError.
/// Act: invoke call_redirect for each disallowed pair.
/// Assert: each call equals its whole expected RedirectError, recovers its exact SingleUseWrapper intact, and leaves the port with zero invocations.
#[test]
fn call_redirect_refuses_disallowed_execution_scopes_ahead_of_port() -> Result<(), String> {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let port = TestRedirectPort::new_arc(declaration, TestPortBehavior::Conformant);
    let deps = build_redirect_call_deps(port.clone(), RedirectCallDepsOverrides::default());
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let disallowed_pairs = [
        (
            "apply_under_saga_compensation",
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            1_u8,
        ),
        (
            "apply_under_saga_finalizer",
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            2_u8,
        ),
        (
            "compensate_under_saga_finalizer",
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            3_u8,
        ),
        (
            "finalize_under_stage_execution",
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::StageExecution,
            4_u8,
        ),
        (
            "finalize_under_saga_compensation",
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            5_u8,
        ),
    ];
    let mut rows = Vec::with_capacity(disallowed_pairs.len());
    for (label, operation, scope_kind, fill) in disallowed_pairs {
        let params = build_redirect_call_params(RedirectCallParamsOverrides {
            plan_params: Some(build_redirect_stage_plan_params(
                RedirectStagePlanParamsOverrides {
                    operation: Some(operation),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope_kind),
                    ..Default::default()
                },
            )),
            envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
                build_redirect_input(RedirectInputOverrides {
                    consent: Some(RedirectConsentInput::PresenceConfirmed {
                        presence_nonce: build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(nonce_form),
                                material: Some(SingleUseMaterial::Public(vec![fill; 32])),
                            },
                        ),
                    }),
                    ..Default::default()
                }),
            ))),
        });
        let expected_nonce =
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![fill; 32])),
            });
        let expected_err =
            RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope,
                    declaration_error: Some(
                        RedirectDeclarationError::ExecutionScopeDisallowedForOperation {
                            operation,
                            scope_kind,
                        },
                    ),
                },
                unconsumed_single_use: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(nonce_form),
                        material: Some(SingleUseMaterial::Public(vec![fill; 32])),
                    },
                )),
            });
        rows.push((label, params, payload, expected_err, expected_nonce));
    }

    for (label, params, payload, expected_err, expected_nonce) in rows {
        // Act
        let err = match poll_ready(call_redirect(&deps, params, payload))? {
            Ok(output) => {
                return Err(format!("expected Err for {label}, got {output:?}"));
            }
            Err(err) => err,
        };

        // Assert
        assert_eq!(err, expected_err, "{label}");
        assert_eq!(
            err.into_unconsumed_single_use(),
            Some(expected_nonce),
            "{label}"
        );
    }
    assert_eq!(port.invoke_count(), 0);
    Ok(())
} // call_redirect_refuses_disallowed_execution_scopes_ahead_of_port

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-PORT-ERROR-PROPAGATED@v3
/// Contract: call_redirect propagates port errors unchanged without altering disposition, opaque MemberSource downcasting, family refusal details, or unconsumed SingleUseWrapper ownership.
/// Arrange: four test ports returning PreEffectFailure MemberSource with SingleUseWrapper, SettledPostEffectFailure MemberSource, SettledPostEffectFailure ReplayedFailure, and PreEffectFailure LiveLeaseConflict, alongside whole expected outer and member errors.
/// Act: invoke call_redirect against each port across Fresh and ResumeByKey envelopes.
/// Assert: every returned RedirectError equals its whole expected outer error, both MemberSource errors downcast to their whole expected SampleRedirectMemberError values, and single-use extraction recovers the exact wrapper on pre-effect errors and None on post-custody errors.
#[test]
fn call_redirect_propagates_port_errors_unchanged() -> Result<(), String> {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let params = build_redirect_call_params(RedirectCallParamsOverrides::default());
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let pre_member_deps = build_redirect_call_deps(
        TestRedirectPort::new_handle(
            declaration.clone(),
            TestPortBehavior::ReturnPreEffectMemberError,
        ),
        RedirectCallDepsOverrides::default(),
    );
    let post_member_deps = build_redirect_call_deps(
        TestRedirectPort::new_handle(
            declaration.clone(),
            TestPortBehavior::ReturnPostCustodyMemberError,
        ),
        RedirectCallDepsOverrides::default(),
    );
    let replayed_deps = build_redirect_call_deps(
        TestRedirectPort::new_handle(declaration.clone(), TestPortBehavior::ReturnReplayedFailure),
        RedirectCallDepsOverrides::default(),
    );
    let lease_deps = build_redirect_call_deps(
        TestRedirectPort::new_handle(declaration, TestPortBehavior::ReturnLiveLeaseConflict),
        RedirectCallDepsOverrides::default(),
    );

    let pre_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0x66_u8; 32])),
                        },
                    ),
                }),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let post_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let replayed_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let lease_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![0x77_u8; 32])),
                        },
                    ),
                }),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    let expected_pre_member_source =
        build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides::default());
    let expected_pre_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_form),
            material: Some(SingleUseMaterial::Public(vec![0x66_u8; 32])),
        });
    let expected_pre_err =
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(expected_pre_member_source.clone()),
            unconsumed_single_use: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x66_u8; 32])),
                },
            )),
        });
    let expected_post_member_source =
        build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides {
            code: Some(503_u16),
            message: Some("npmrc_atomic_rename_failed".to_owned()),
        });
    let expected_post_err =
        RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
            disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
            member_source: Box::new(expected_post_member_source.clone()),
        });
    let expected_replayed_err =
        RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
            disposition: RedirectReplayDisposition::SettledPostEffectFailure,
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        });
    let expected_lease_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_form),
            material: Some(SingleUseMaterial::Public(vec![0x77_u8; 32])),
        });
    let expected_lease_err =
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x77_u8; 32])),
                },
            )),
        });

    // Act
    let pre_err = match poll_ready(call_redirect(&pre_member_deps, params, pre_payload))? {
        Ok(output) => return Err(format!("expected pre-effect member err, got {output:?}")),
        Err(err) => err,
    };
    let post_err = match poll_ready(call_redirect(&post_member_deps, params, post_payload))? {
        Ok(output) => return Err(format!("expected post-custody member err, got {output:?}")),
        Err(err) => err,
    };
    let replayed_err = match poll_ready(call_redirect(&replayed_deps, params, replayed_payload))? {
        Ok(output) => return Err(format!("expected replayed err, got {output:?}")),
        Err(err) => err,
    };
    let lease_err = match poll_ready(call_redirect(&lease_deps, params, lease_payload))? {
        Ok(output) => return Err(format!("expected lease conflict err, got {output:?}")),
        Err(err) => err,
    };

    // Assert
    assert_eq!(pre_err, expected_pre_err);
    assert_eq!(
        pre_err.downcast_member_source::<SampleRedirectMemberError>(),
        Some(&expected_pre_member_source)
    );
    assert_eq!(
        pre_err.into_unconsumed_single_use(),
        Some(expected_pre_nonce)
    );

    assert_eq!(post_err, expected_post_err);
    assert_eq!(
        post_err.downcast_member_source::<SampleRedirectMemberError>(),
        Some(&expected_post_member_source)
    );
    assert_eq!(post_err.into_unconsumed_single_use(), None);

    assert_eq!(replayed_err, expected_replayed_err);
    assert_eq!(replayed_err.into_unconsumed_single_use(), None);

    assert_eq!(lease_err, expected_lease_err);
    assert_eq!(
        lease_err.into_unconsumed_single_use(),
        Some(expected_lease_nonce)
    );
    Ok(())
} // call_redirect_propagates_port_errors_unchanged
