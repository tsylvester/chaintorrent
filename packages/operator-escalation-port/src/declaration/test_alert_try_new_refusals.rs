//! Unit tests for [`super::OperatorEscalationAlertProduct::try_new`] custody-safety, protocol-anchor, compensation-trail, and checked framing ceiling refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdentityError, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    arb_malformed_deployment_id, build_entitlement_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::{
    CORRELATION_ID_BYTE_LENGTH, CompensationStepSummaryOverrides,
    CustodiedMaterialSummaryOverrides, EscalationDiagnosticContextOverrides,
    EscalationReplayWitness, HostCompensationAlertViewOverrides,
    HostUnresolvableLeaseAlertViewOverrides, MAX_COMPENSATION_TRAIL_STEPS,
    MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, MAX_SECRET_BYTE_LENGTH,
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationDeclarationError, ProtocolEscalationAnchorOverrides,
    ProtocolUnresolvableLeaseAlertViewOverrides, build_compensation_step_summary,
    build_custodied_material_summary, build_escalation_diagnostic_context,
    build_evm_protocol_escalation_anchor, build_host_compensation_alert_view,
    build_host_unresolvable_lease_alert_view,
    build_operator_escalation_alert_product_constructor_params,
    build_protocol_unresolvable_lease_alert_view, checked_alert_frame_append,
};

/// Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-TRY-NEW-CUSTODY-MEMORY-ONLY-OR-BOUNDS-REFUSED, BRANCH-ALERT-TRY-NEW-PROTOCOL-ANCHOR-MISMATCH, BRANCH-ALERT-TRY-NEW-COMPENSATION-TRAIL-INVALID, BRANCH-ALERT-TRY-NEW-ENCODING-OVERFLOW-OR-CEILING
/// Contract: OperatorEscalationAlertProduct::try_new refuses MemoryOnly or out-of-bounds secret/single-use descriptors, mismatched protocol chain/principal/entitlement/rotation-witness/malformed-wrapper anchors, empty/oversized/non-compensation/cross-correlation trails, and overflowing or >8192B canonical frame dimensions.
/// Arrange: single-violation alert constructor parameter fixtures for custody, protocol anchor, compensation trail, and checked frame length bounds.
/// Act: invoke OperatorEscalationAlertProduct::try_new and checked_alert_frame_append across each refusal case.
/// Assert: every refusal returns its exact whole OperatorEscalationDeclarationError variant (including EmptyProductEncoding from DeploymentIdentityError on a shrunk malformed embedded product wrapper).
#[test]
fn alert_try_new_refuses_custody_protocol_anchor_compensation_trail_and_ceiling_violations() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x31_u8; 32]),
    );
    let mut dep_tree = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
        .expect("malformed deployment_id tree");
    while dep_tree.simplify() {}
    let malformed_dep = dep_tree.current();

    let mem_secret_diag =
        build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
            custodied_material: Some(build_custodied_material_summary(
                CustodiedMaterialSummaryOverrides {
                    custodied_secret_form: Some(Some(SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 32,
                    })),
                    ..CustodiedMaterialSummaryOverrides::default()
                },
            )),
            ..EscalationDiagnosticContextOverrides::default()
        });
    let zero_secret_diag =
        build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
            custodied_material: Some(build_custodied_material_summary(
                CustodiedMaterialSummaryOverrides {
                    custodied_secret_form: Some(Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 0,
                    })),
                    ..CustodiedMaterialSummaryOverrides::default()
                },
            )),
            ..EscalationDiagnosticContextOverrides::default()
        });
    let mem_su_diag = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        custodied_material: Some(build_custodied_material_summary(
            CustodiedMaterialSummaryOverrides {
                custodied_single_use_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: 32,
                    },
                })),
                ..CustodiedMaterialSummaryOverrides::default()
            },
        )),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let over_su_diag = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        custodied_material: Some(build_custodied_material_summary(
            CustodiedMaterialSummaryOverrides {
                custodied_single_use_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH + 1,
                })),
                ..CustodiedMaterialSummaryOverrides::default()
            },
        )),
        ..EscalationDiagnosticContextOverrides::default()
    });

    let bad_ns_anchor = build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides {
        caip2_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(512_001),
            },
        )),
        ..ProtocolEscalationAnchorOverrides::default()
    });
    let bad_principal_anchor =
        build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides {
            principal_id: Some(Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            ))),
            ..ProtocolEscalationAnchorOverrides::default()
        });
    let bad_entitlement_anchor =
        build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides {
            entitlement_id: Some(Some(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            ))),
            ..ProtocolEscalationAnchorOverrides::default()
        });
    let zero_rot_anchor = build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides {
        replay_witness: Some(Some(EscalationReplayWitness::AnchorKeyRotation {
            rotation_counter: 0,
            replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
        })),
        ..ProtocolEscalationAnchorOverrides::default()
    });
    let bad_mode_rot_anchor =
        build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides {
            replay_witness: Some(Some(EscalationReplayWitness::AnchorKeyRotation {
                rotation_counter: 1,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            })),
            ..ProtocolEscalationAnchorOverrides::default()
        });
    let malformed_dep_anchor =
        build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides {
            deployment_id: Some(Some(malformed_dep)),
            ..ProtocolEscalationAnchorOverrides::default()
        });

    let bad_scope_step = build_compensation_step_summary(CompensationStepSummaryOverrides {
        step_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            },
        )),
        ..CompensationStepSummaryOverrides::default()
    });
    let mismatched_corr_step = build_compensation_step_summary(CompensationStepSummaryOverrides {
        step_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                correlation_id: Some([0xFE_u8; CORRELATION_ID_BYTE_LENGTH]),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            },
        )),
        ..CompensationStepSummaryOverrides::default()
    });
    let oversized_steps =
        vec![
            build_compensation_step_summary(CompensationStepSummaryOverrides::default());
            MAX_COMPENSATION_TRAIL_STEPS + 1
        ];

    let cases = [
        (
            "memory_only_secret",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(mem_secret_diag),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::MemoryOnlyCustodySecretForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        ),
        (
            "zero_secret_byte_length",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(zero_secret_diag),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::CustodiedSecretByteLengthOutOfBounds {
                declared_byte_length: 0,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_SECRET_BYTE_LENGTH,
            },
        ),
        (
            "memory_only_single_use",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(mem_su_diag),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::MemoryOnlyCustodySecretForbidden {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        ),
        (
            "oversized_single_use_byte_length",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(over_su_diag),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::CustodiedSingleUseByteLengthOutOfBounds {
                declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH + 1,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
            },
        ),
        (
            "protocol_namespace_mismatch",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                        build_protocol_unresolvable_lease_alert_view(
                            ProtocolUnresolvableLeaseAlertViewOverrides {
                                diagnostic: None,
                                protocol_anchor: Some(bad_ns_anchor),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::ProtocolChainNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "protocol_principal_mismatch",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                        build_protocol_unresolvable_lease_alert_view(
                            ProtocolUnresolvableLeaseAlertViewOverrides {
                                diagnostic: None,
                                protocol_anchor: Some(bad_principal_anchor),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::ProtocolPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "protocol_entitlement_mismatch",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                        build_protocol_unresolvable_lease_alert_view(
                            ProtocolUnresolvableLeaseAlertViewOverrides {
                                diagnostic: None,
                                protocol_anchor: Some(bad_entitlement_anchor),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::ProtocolEntitlementFormMismatch {
                expected_form: EntitlementIdFormDescriptor::EvmUint256,
                actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "zero_rotation_counter",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                        build_protocol_unresolvable_lease_alert_view(
                            ProtocolUnresolvableLeaseAlertViewOverrides {
                                diagnostic: None,
                                protocol_anchor: Some(zero_rot_anchor),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::InvalidRotationReplayWitness {
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                rotation_counter: 0,
            },
        ),
        (
            "wrong_rotation_replay_mode",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                        build_protocol_unresolvable_lease_alert_view(
                            ProtocolUnresolvableLeaseAlertViewOverrides {
                                diagnostic: None,
                                protocol_anchor: Some(bad_mode_rot_anchor),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::InvalidRotationReplayWitness {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                rotation_counter: 1,
            },
        ),
        (
            "malformed_deployment_id",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                        build_protocol_unresolvable_lease_alert_view(
                            ProtocolUnresolvableLeaseAlertViewOverrides {
                                diagnostic: None,
                                protocol_anchor: Some(malformed_dep_anchor),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::DeploymentIdentity(
                DeploymentIdentityError::EmptyProductEncoding,
            ),
        ),
        (
            "empty_compensation_trail",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessCompensationAlert(
                        build_host_compensation_alert_view(HostCompensationAlertViewOverrides {
                            diagnostic: None,
                            compensation_steps: Some(Vec::new()),
                        }),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::EmptyCompensationTrail,
        ),
        (
            "oversized_compensation_trail",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessCompensationAlert(
                        build_host_compensation_alert_view(HostCompensationAlertViewOverrides {
                            diagnostic: None,
                            compensation_steps: Some(oversized_steps),
                        }),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::CompensationTrailExceedsMaximum {
                actual_steps: MAX_COMPENSATION_TRAIL_STEPS + 1,
                max_steps: MAX_COMPENSATION_TRAIL_STEPS,
            },
        ),
        (
            "invalid_compensation_step_scope",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessCompensationAlert(
                        build_host_compensation_alert_view(HostCompensationAlertViewOverrides {
                            diagnostic: None,
                            compensation_steps: Some(vec![bad_scope_step]),
                        }),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::InvalidCompensationStepScope {
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
        ),
        (
            "mismatched_compensation_step_correlation",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessCompensationAlert(
                        build_host_compensation_alert_view(HostCompensationAlertViewOverrides {
                            diagnostic: None,
                            compensation_steps: Some(vec![mismatched_corr_step]),
                        }),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::CompensationStepCorrelationMismatch,
        ),
    ];

    for (case_name, params, expected_err) in cases {
        // Act
        let outcome = OperatorEscalationAlertProduct::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "case {case_name}");
    }

    // Act
    let overflow_res = checked_alert_frame_append(usize::MAX, 1);
    let ceiling_res = checked_alert_frame_append(MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, 1);

    // Assert
    assert_eq!(
        overflow_res,
        Err(OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)
    );
    assert_eq!(
        ceiling_res,
        Err(
            OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1,
                max_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
            }
        )
    );
} // alert_try_new_refuses_custody_protocol_anchor_compensation_trail_and_ceiling_violations
