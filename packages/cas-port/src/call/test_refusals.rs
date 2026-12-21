//! Unit tests for `call_cas` pre-effect refusal branches (`UnselectedIdentifier`, execution-context, read-only `ResumeByKey`, and pre-decode receipt checks) with single-use move recovery and secret-free `tracing::warn!` verification.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::{
    CasIdentifier, CasInputSlotName, CasOperationKind, CasPinFormDescriptor,
    CasReadOnlyOperationKind, CasStagePlanParamsOverrides, build_cas_stage_plan_params,
};
use crate::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasReadOnlyResumeRefusalErrorParams, CasTicketEligibleRefusalDetail,
    CasUnselectedMemberErrorParams,
};
use crate::port::{
    CasCallPayloadOverrides, CasCommitArtifactInputOverrides, CasInputOverrides,
    CasInvocationEnvelope, CasOperationInput, CasProjectPinSlotOverrides, build_cas_call_payload,
    build_cas_commit_artifact_input, build_cas_input, build_cas_inspect_cache_policy_input,
    build_cas_project_pin_slot, build_cas_serve_hit_input,
};

use super::call_cas;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_registered_member,
};
use super::mock_fixtures::block_on_future;
use super::test_harness::{InMemoryTestPort, PortFaultMode, SharedTestPort};
use super::test_telemetry::capture_call_telemetry;

/// Covers: PR-04, PR-05, PR-06, BRANCH-CALL-UNSELECTED-MEMBER
/// Contract: call_cas refuses unselected CasIdentifier across Fresh (with SingleUseWrapper) and ResumeByKey ahead of port work, recovering any ticket intact and emitting a secret-free tracing::warn! inside cas_port.call.
/// Arrange: empty CasCallDeps paired with a Fresh CommitArtifact payload carrying a PublicUnscoped SingleUseWrapper containing marker bytes, and a ResumeByKey payload.
/// Act: invoke call_cas inside capture_call_telemetry for both envelopes.
/// Assert: both resolve to exact expected UnselectedIdentifier ValueRefusal CasError, Fresh recovers the exact ticket under constant-time eq, and tracing captures cas_port.call span and secret-free warn event.
#[test]
fn call_cas_refuses_unselected_member_and_recovers_single_use_ticket() {
    // Arrange
    let empty_deps = build_cas_call_deps(Default::default());
    let params = build_cas_call_params(Default::default());
    let marker = b"UNSELECTED_TICKET_MARKER";
    let fresh_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )))),
        ..Default::default()
    });
    let resume_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_fresh_err = CasError::from_unselected_member(CasUnselectedMemberErrorParams {
        disposition: CasPreEffectDisposition::ValueRefusal,
        operation: CasOperationKind::CommitArtifact,
        identifier: CasIdentifier::Filesystem,
        unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            },
        )),
    });
    let expected_resume_err = CasError::from_unselected_member(CasUnselectedMemberErrorParams {
        disposition: CasPreEffectDisposition::ValueRefusal,
        operation: CasOperationKind::CommitArtifact,
        identifier: CasIdentifier::Filesystem,
        unconsumed_single_use_ticket: None,
    });

    // Act
    let fresh_cap = capture_call_telemetry(&empty_deps, params, fresh_payload);
    let resume_cap = capture_call_telemetry(&empty_deps, params, resume_payload);

    // Assert
    let fresh_err = fresh_cap.value.expect_err("unselected Fresh must refuse");
    assert_eq!(fresh_err, expected_fresh_err);
    assert_eq!(
        fresh_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            }
        ))
    );
    let resume_err = resume_cap
        .value
        .expect_err("unselected ResumeByKey must refuse");
    assert_eq!(resume_err, expected_resume_err);
    assert!(resume_err.into_unconsumed_single_use_ticket().is_none());
    assert_eq!(fresh_cap.telemetry.spans.len(), 1);
    assert_eq!(fresh_cap.telemetry.spans[0].name, "cas_port.call");
    assert_eq!(fresh_cap.telemetry.events.len(), 1);
    assert_eq!(fresh_cap.telemetry.events[0].level, tracing::Level::WARN);
    let event_dump = format!("{:?}", fresh_cap.telemetry.events[0].fields);
    assert!(!event_dump.contains("UNSELECTED_TICKET_MARKER"));
    assert_eq!(
        fresh_cap.telemetry.events[0]
            .fields
            .get("disposition")
            .map(String::as_str),
        Some("value_refusal")
    );
} // call_cas_refuses_unselected_member_and_recovers_single_use_ticket

/// Covers: PR-04, PR-05, PR-06, BRANCH-CALL-INVALID-EXECUTION-CONTEXT, BRANCH-CALL-READ-ONLY-RESUME-REFUSED
/// Contract: call_cas refuses SagaRun scope, unadmitted execution scope, read-only fencing token, and read-only ResumeByKey ahead of port work while recovering any unconsumed SingleUseWrapper by move.
/// Arrange: registered cohesive Filesystem member paired with SagaRun CommitArtifact carrying a ticket, SagaFinalizer CommitArtifact carrying a ticket, read-only ServeHit with Some(FencingToken) carrying a ticket, and read-only ServeHit/InspectCachePolicy ResumeByKey payloads.
/// Act: invoke call_cas for each invalid execution-context payload.
/// Assert: port receives zero invocations, scope/fencing errors match expected ValueRefusal with moved ticket recovery, and read-only ResumeByKey returns ResumeByKeyRefusedOnReadOnlyOperation with None ticket.
#[test]
fn call_cas_refuses_invalid_execution_context_and_read_only_resume() {
    // Arrange
    let SharedTestPort { spy, port } = InMemoryTestPort::shared(PortFaultMode::Normal);
    let deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(port, Default::default()),
        )])),
    });
    let marker = b"BAD_SCOPE_TICKET";
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let saga_payload = build_cas_call_payload(CasCallPayloadOverrides {
        idempotency_key: Some(saga_key),
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )))),
        ..Default::default()
    });
    let unadmitted_exec_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        });
    let unadmitted_exec_payload = build_cas_call_payload(CasCallPayloadOverrides {
        idempotency_key: Some(unadmitted_exec_key),
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )))),
        ..Default::default()
    });
    let serve_params = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::ServeHit),
            requested_finality: Some(None),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let inspect_params = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::InspectCachePolicy),
            requested_finality: Some(None),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let serve_fencing_payload = build_cas_call_payload(CasCallPayloadOverrides {
        recovery_fencing_token: Some(Some(FencingToken::initial())),
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: Some(CasOperationInput::ServeHit(build_cas_serve_hit_input(
                    Default::default(),
                ))),
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let serve_resume_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let inspect_resume_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let saga_res = block_on_future(call_cas(
        &deps,
        build_cas_call_params(Default::default()),
        saga_payload,
    ));
    let unadmitted_exec_res = block_on_future(call_cas(
        &deps,
        build_cas_call_params(Default::default()),
        unadmitted_exec_payload,
    ));
    let fencing_res = block_on_future(call_cas(&deps, serve_params, serve_fencing_payload));
    let serve_resume_res = block_on_future(call_cas(&deps, serve_params, serve_resume_payload));
    let inspect_resume_res =
        block_on_future(call_cas(&deps, inspect_params, inspect_resume_payload));

    // Assert
    assert_eq!(spy.invocation_count(), 0);
    let saga_err = saga_res.expect_err("SagaRun scope must refuse");
    assert_eq!(
        saga_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                actual_scope: IdempotencyScopeKind::SagaRun,
            },
            unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                }
            )),
        })
    );
    assert_eq!(
        saga_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            }
        ))
    );
    let unadmitted_exec_err =
        unadmitted_exec_res.expect_err("unadmitted execution scope must refuse");
    assert_eq!(
        unadmitted_exec_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                actual_scope: IdempotencyScopeKind::SagaFinalizer,
            },
            unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                }
            )),
        })
    );
    assert_eq!(
        unadmitted_exec_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            }
        ))
    );
    let fencing_err = fencing_res.expect_err("read-only fencing token must refuse");
    assert_eq!(
        fencing_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::ServeHit,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                actual_scope: IdempotencyScopeKind::StageExecution,
            },
            unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                }
            )),
        })
    );
    assert_eq!(
        fencing_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            }
        ))
    );
    let serve_resume_err =
        serve_resume_res.expect_err("read-only ServeHit ResumeByKey must refuse");
    assert_eq!(
        serve_resume_err,
        CasError::from_read_only_resume_refusal(CasReadOnlyResumeRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasReadOnlyOperationKind::ServeHit,
            member: Some(CasIdentifier::Filesystem),
        })
    );
    assert!(
        serve_resume_err
            .into_unconsumed_single_use_ticket()
            .is_none()
    );
    let inspect_resume_err =
        inspect_resume_res.expect_err("read-only InspectCachePolicy ResumeByKey must refuse");
    assert_eq!(
        inspect_resume_err,
        CasError::from_read_only_resume_refusal(CasReadOnlyResumeRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasReadOnlyOperationKind::InspectCachePolicy,
            member: Some(CasIdentifier::Filesystem),
        })
    );
    assert!(
        inspect_resume_err
            .into_unconsumed_single_use_ticket()
            .is_none()
    );
} // call_cas_refuses_invalid_execution_context_and_read_only_resume

/// Covers: PR-04, PR-05, BRANCH-CALL-FRESH-PRE-DECODE-REFUSED
/// Contract: call_cas refuses mismatched operation input, secret-backed SingleUseWrapper, empty commit slices, and invalid CasProjectPinSlot ahead of accept_cas_forms and port invocation, returning any unconsumed ticket intact without leaking secret bytes in tracing.
/// Arrange: registered cohesive Filesystem member and four Fresh payloads triggering each pre-decode refusal category.
/// Act: invoke call_cas over the secret-ticket payload inside capture_call_telemetry and over the remaining three payloads via call_cas.
/// Assert: port receives zero invocations, each error equals the expected ValueRefusal with exact moved ticket recovery, and tracing output omits raw secret marker bytes.
#[test]
fn call_cas_refuses_pre_decode_violations_and_keeps_secret_tickets_redacted() {
    // Arrange
    let SharedTestPort { spy, port } = InMemoryTestPort::shared(PortFaultMode::Normal);
    let deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(port, Default::default()),
        )])),
    });
    let commit_params = build_cas_call_params(Default::default());
    let secret_marker = b"TOP_SECRET_PIECE_KEY_999";
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: secret_marker.len(),
    };
    let secret_ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(secret_marker.to_vec()),
            },
        ))),
    });
    let expected_secret_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(secret_marker.to_vec()),
                },
            ))),
        });
    let recovered_secret_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(secret_marker.to_vec()),
                },
            ))),
        });

    let secret_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                single_use_ticket: Some(Some(secret_ticket)),
                ..Default::default()
            },
        )))),
        ..Default::default()
    });
    let mismatched_op_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: Some(CasOperationInput::InspectCachePolicy(
                    build_cas_inspect_cache_policy_input(Default::default()),
                )),
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"MISMATCH_OP".to_vec())),
                        ..Default::default()
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let empty_slices_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: Some(CasOperationInput::CommitArtifact(
                    build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                        tarball_slices: Some(Vec::new()),
                        ..Default::default()
                    }),
                )),
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"EMPTY_SLICES".to_vec())),
                        ..Default::default()
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let bad_pin_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: Some(CasOperationInput::CommitArtifact(
                    build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                        pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                            pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
                            project_pin_id: Some(None),
                        })),
                        ..Default::default()
                    }),
                )),
                single_use_ticket: None,
            },
        )))),
        ..Default::default()
    });

    // Act
    let secret_cap = capture_call_telemetry(&deps, commit_params, secret_payload);
    let mismatch_res = block_on_future(call_cas(&deps, commit_params, mismatched_op_payload));
    let empty_res = block_on_future(call_cas(&deps, commit_params, empty_slices_payload));
    let bad_pin_res = block_on_future(call_cas(&deps, commit_params, bad_pin_payload));

    // Assert
    assert_eq!(spy.invocation_count(), 0);
    let secret_err = secret_cap.value.expect_err("secret ticket must refuse");
    assert_eq!(
        secret_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
                secret_form,
            },
            unconsumed_single_use_ticket: Some(expected_secret_ticket),
        })
    );
    assert_eq!(
        secret_err.into_unconsumed_single_use_ticket(),
        Some(recovered_secret_ticket)
    );
    let telemetry_text = format!("{:?}", secret_cap.telemetry);
    assert!(!telemetry_text.contains("TOP_SECRET_PIECE_KEY_999"));
    let mismatch_err = mismatch_res.expect_err("mismatched operation input must refuse");
    assert_eq!(
        mismatch_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            },
            unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"MISMATCH_OP".to_vec())),
                    ..Default::default()
                }
            )),
        })
    );
    assert_eq!(
        mismatch_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"MISMATCH_OP".to_vec())),
                ..Default::default()
            }
        ))
    );
    let empty_err = empty_res.expect_err("empty slice vector must refuse");
    assert_eq!(
        empty_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TarballVerifiedSlice,
            },
            unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"EMPTY_SLICES".to_vec())),
                    ..Default::default()
                }
            )),
        })
    );
    assert_eq!(
        empty_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"EMPTY_SLICES".to_vec())),
                ..Default::default()
            }
        ))
    );
    let bad_pin_err = bad_pin_res.expect_err("invalid pin slot must refuse");
    assert_eq!(
        bad_pin_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::ProjectPin,
            },
            unconsumed_single_use_ticket: None,
        })
    );
    assert!(bad_pin_err.into_unconsumed_single_use_ticket().is_none());
} // call_cas_refuses_pre_decode_violations_and_keeps_secret_tickets_redacted
