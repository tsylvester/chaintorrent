//! Unit tests covering retry-alert decode refusals, upstream descriptor projection/conflict checks, and retry-alert key/digest mismatches for [`super::reconcile_operator_escalation`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapperError};
use protocol_products::deployment_identity::ProductKeyedDigestParams;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleObjectRole, MerkleRootForm};

use crate::acceptance::{
    EscalationUpstreamDescriptorBindingsOverrides, OperatorEscalationCompositionRefusal,
    build_escalation_upstream_descriptor_bindings,
};
use crate::declaration::{
    ContentCommitmentAnchor, CustodiedMaterialSummaryOverrides, EscalatedDurableJobState,
    EscalationDiagnosticContextOverrides, EscalationProtocolProfile, EscalationReplayWitness,
    HostUnresolvableLeaseAlertViewOverrides, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
    OperatorEscalationIncidentKind, OperatorEscalationPlanParams,
    ProtocolEscalationAnchorOverrides, ProtocolUnresolvableLeaseAlertViewOverrides,
    build_content_commitment_anchor, build_custodied_material_summary,
    build_escalation_diagnostic_context, build_evm_protocol_escalation_anchor,
    build_host_unresolvable_lease_alert_view, build_operator_escalation_alert_product,
    build_protocol_unresolvable_lease_alert_view, build_raw_operator_escalation_alert_product,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};

use super::interface::{
    EscalationDescriptorConflictField, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileProtocolError, OperatorEscalationReconcileRequest,
};
use super::interface_outcomes::SubstituteStoreAndDeps;
use super::mock::{
    EscalationDigestKeyMaterialOverrides, OperatorEscalationReconcileParamsOverrides,
    OperatorEscalationReconcilePayloadOverrides, SingleEscalationReconcileRequestOverrides,
    build_escalation_digest_key_material, build_operator_escalation_reconcile_params,
    build_operator_escalation_reconcile_payload, build_single_escalation_reconcile_request,
};
use super::reconcile_operator_escalation;
use super::test_harness::{ScriptedEscalationPort, poll_future_with_telemetry};
use super::test_seed::{make_deps, new_substitute_and_deps};

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-RETRY-ALERT-DECODE-REFUSAL
/// Contract: corrupt bytes on a form-matching retry_alert fail closed inside OperatorEscalationError MemberSource (ValueRefusal) downcastable to OperatorEscalationDeclarationError.
/// Arrange: HostProcessUnresolvableLease alert product carrying empty 0-byte encoding.
/// Act: invoke reconcile_operator_escalation and downcast the returned opaque member source.
/// Assert: returns whole-equal ValueRefusal MemberSource outer OperatorEscalationError downcastable to OperatorEscalationDeclarationError::EmptyProductEncoding with zero port calls.
#[test]
fn retry_alert_decode_refusal_preserves_declaration_error_as_opaque_member_source() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(store_deps, port.handle(), None);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let corrupt_alert = build_raw_operator_escalation_alert_product(
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
        Vec::new(),
    );
    let stage_key = build_stage_idempotency_key(Default::default());
    let expected_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::ValueRefusal,
            source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: params.degraded_dependency,
        recovery_action: params.recovery_action,
        idempotency_key: Some(stage_key),
        escalated_capability: None,
    });
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        retry_alert: Some(Some(corrupt_alert)),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });

    // Act
    let result =
        poll_future_with_telemetry(reconcile_operator_escalation(&deps, params, payload)).output;

    // Assert
    assert_eq!(
        result,
        Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
            Box::new(expected_outer)
        ))
    );
    match result {
        Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(err)) => {
            assert_eq!(
                err.downcast_member_source_ref::<OperatorEscalationDeclarationError>(),
                Some(&OperatorEscalationDeclarationError::EmptyProductEncoding)
            );
        }
        other => panic!("expected ValueRefusal MemberSource, got {other:?}"),
    }
    assert_eq!(port.reconcile_call_count(), 0);
} // retry_alert_decode_refusal_preserves_declaration_error_as_opaque_member_source

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-UPSTREAM-DESCRIPTOR-CONFLICT-OR-REFUSAL
/// Contract: projecting EscalationUpstreamDescriptorBindings from decoded alerts (including ContentCommitmentAnchor and ProtocolEscalationAnchor with replay witnesses) refuses conflicting caller bindings with ConflictingUpstreamDescriptors and post-projection composition refusals with Composition.
/// Arrange: (1) BaseEvm protocol alert carrying ContentCommitmentAnchor (Ciphertext) and AccountIntent replay witness paired with conflicting ContentCommitmentRoot caller bindings, and (2) BaseEvm alert with AccountIntent paired with caller ClaimVoucher binding triggering ConflictingReplayWitnessForms.
/// Act: invoke reconcile_operator_escalation on both conflicting configurations.
/// Assert: returns Protocol(ConflictingUpstreamDescriptors { ContentCommitmentRoot }) and Composition(ConflictingReplayWitnessForms) respectively.
#[test]
fn alert_upstream_descriptor_projection_refuses_conflicts_and_composition_violations() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(store_deps, port.handle(), None);
    let params =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            escalation_plan_params: Some(OperatorEscalationPlanParams {
                expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                expected_protocol_profile: EscalationProtocolProfile::BaseEvm,
            }),
            ..Default::default()
        });
    let stage_key = build_stage_idempotency_key(Default::default());
    let anchor_commitment = ContentCommitmentAnchor {
        object_role: MerkleObjectRole::Ciphertext,
        merkle_root: build_content_commitment_anchor(Default::default()).merkle_root,
    };
    let diagnostic = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        idempotency_key: Some(stage_key),
        durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        custodied_material: Some(build_custodied_material_summary(
            CustodiedMaterialSummaryOverrides {
                custodied_secret_form: Some(Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                })),
                content_commitment: Some(Some(anchor_commitment)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let evm_anchor = build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides {
        replay_witness: Some(Some(EscalationReplayWitness::AccountIntent {
            action_kind: protocol_products::intent_and_voucher_forms::IntentActionKind::Lock,
            intent_nonce: protocol_products::intent_and_voucher_forms::build_intent_nonce(
                Default::default(),
            ),
        })),
        ..Default::default()
    });
    let evm_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            view: Some(OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                build_protocol_unresolvable_lease_alert_view(
                    ProtocolUnresolvableLeaseAlertViewOverrides {
                        diagnostic: Some(diagnostic),
                        protocol_anchor: Some(evm_anchor),
                    },
                ),
            )),
        },
    );

    let conflicting_root_payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        retry_alert: Some(Some(evm_alert.clone())),
                        ..Default::default()
                    },
                ),
            )),
            upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides {
                    content_commitment_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    })),
                    caip2_namespace: Some(Some(Caip2ChainNamespace::Eip155)),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let conflicting_witness_payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        retry_alert: Some(Some(evm_alert)),
                        ..Default::default()
                    },
                ),
            )),
            upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides {
                    custodied_secret_form: Some(None),
                    custodied_single_use_form: Some(None),
                    content_commitment_root_form: Some(None),
                    caip2_namespace: Some(Some(Caip2ChainNamespace::Eip155)),
                    claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });

    // Act
    let conflict_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params.clone(),
        conflicting_root_payload,
    ))
    .output;
    let witness_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params,
        conflicting_witness_payload,
    ))
    .output;

    // Assert
    assert_eq!(
        conflict_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                field_name: EscalationDescriptorConflictField::ContentCommitmentRoot,
            }
        ))
    );
    assert_eq!(
        witness_res,
        Err(OperatorEscalationReconcileErrorReturn::Composition(
            OperatorEscalationCompositionRefusal::ConflictingReplayWitnessForms {
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            }
        ))
    );
} // alert_upstream_descriptor_projection_refuses_conflicts_and_composition_violations

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-RETRY-ALERT-KEY-OR-DIGEST-MISMATCH
/// Contract: reconcile_operator_escalation refuses retry alerts whose diagnostic key diverges from stage_key, whose digest witness fails KMAC256 calculation, or whose computed digest diverges from expected_fingerprint.
/// Arrange: (1) alert carrying distinct stage_key, (2) digest witness with empty digest_key, and (3) valid digest witness paired with a distinct expected_fingerprint.
/// Act: invoke reconcile_operator_escalation across all three cases.
/// Assert: returns AlertStageKeyMismatch, AlertDigestCalculation, and AlertDigestFingerprintMismatch respectively ahead of store I/O.
#[test]
fn retry_alert_key_and_digest_witness_mismatches_fail_before_store_io() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(store_deps, port.handle(), None);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let target_key = build_stage_idempotency_key(Default::default());
    let other_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_001_000),
        ..Default::default()
    });
    let alert_for_other_key = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(build_escalation_diagnostic_context(
                        EscalationDiagnosticContextOverrides {
                            idempotency_key: Some(other_key),
                            ..Default::default()
                        },
                    )),
                }),
            )),
            ..Default::default()
        },
    );
    let alert_for_target = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(build_escalation_diagnostic_context(
                        EscalationDiagnosticContextOverrides {
                            idempotency_key: Some(target_key),
                            ..Default::default()
                        },
                    )),
                }),
            )),
            ..Default::default()
        },
    );
    let valid_witness = build_escalation_digest_key_material(Default::default());
    let computed_digest = alert_for_target
        .keyed_digest(ProductKeyedDigestParams {
            secret: &valid_witness.key_secret,
            digest_key: &valid_witness.digest_key,
            context: &valid_witness.transcript_context,
        })
        .expect("valid keyed digest");
    let computed_fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: computed_digest,
    })
    .expect("valid computed fingerprint");
    let wrong_expected_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(KeyedDigest {
            bytes: [0xEE_u8; 64],
        }),
    });
    assert_ne!(computed_fp, wrong_expected_fp);

    // Act
    let key_mismatch_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params.clone(),
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(target_key),
                        retry_alert: Some(Some(alert_for_other_key)),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        }),
    ))
    .output;
    let digest_calc_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params.clone(),
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(target_key),
                        retry_alert: Some(Some(alert_for_target.clone())),
                        ..Default::default()
                    },
                ),
            )),
            digest_witness: Some(Some(build_escalation_digest_key_material(
                EscalationDigestKeyMaterialOverrides {
                    digest_key: Some(Vec::new()),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }),
    ))
    .output;
    let fp_mismatch_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params,
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(target_key),
                        expected_fingerprint: Some(Some(wrong_expected_fp)),
                        retry_alert: Some(Some(alert_for_target)),
                    },
                ),
            )),
            digest_witness: Some(Some(valid_witness)),
            ..Default::default()
        }),
    ))
    .output;

    // Assert
    assert_eq!(
        key_mismatch_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::AlertStageKeyMismatch {
                expected_key: target_key,
                alert_key: other_key,
            }
        ))
    );
    assert_eq!(
        digest_calc_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::AlertDigestCalculation(
                OperatorEscalationDeclarationError::SecretWrapper(
                    SecretWrapperError::EmptyDigestKey
                )
            )
        ))
    );
    assert_eq!(
        fp_mismatch_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch {
                expected_fingerprint: wrong_expected_fp,
                computed_fingerprint: computed_fp,
            }
        ))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // retry_alert_key_and_digest_witness_mismatches_fail_before_store_io
