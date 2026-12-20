//! Unit tests for stage finality, DAG topological ordering, crash-repetition policy, plan/slot alert-form refusals, and output-form computation across receipt and DAG-fold profiles.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    EscalatedDurableJobState, EscalationCrashRepetition, EscalationInheritedProperty,
    EscalationOutputFieldInheritance, EscalationProtocolProfile,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationFinalityMode,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
    OperatorEscalationInnerDependencyKind, OperatorEscalationInputSlot,
    OperatorEscalationMemberDeclarationParamsOverrides, OperatorEscalationPlanParamsOverrides,
    OperatorEscalationReceiptFormDescriptor, build_operator_escalation_member_declaration,
    build_operator_escalation_plan_params,
};

use super::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    EscalationUpstreamDescriptorBindingsOverrides, OperatorEscalationAcceptanceDepsOverrides,
    OperatorEscalationAcceptanceFn, OperatorEscalationAcceptanceParamsOverrides,
    OperatorEscalationAcceptancePayloadOverrides, OperatorEscalationAcceptedForms,
    OperatorEscalationCompositionRefusal, accept_operator_escalation,
    build_escalation_upstream_descriptor_bindings, build_operator_escalation_acceptance_deps,
    build_operator_escalation_acceptance_params, build_operator_escalation_acceptance_payload,
    mock_accept_operator_escalation,
};

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-FINALITY-MODE-MISMATCH
/// Contract: accept_operator_escalation refuses stage wirings expecting Compensable or Terminal finality from a Resumable operator-escalation member.
/// Arrange: valid acceptance deps and payload paired with Compensable and Terminal stage_expected_finality overrides.
/// Act: invoke accept_operator_escalation for Compensable and Terminal expected finality modes.
/// Assert: each call returns Err(FinalityModeMismatch) pairing the requested expected_mode with declared_mode Resumable.
#[test]
fn accept_operator_escalation_refuses_non_resumable_stage_expected_finality_modes() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides::default(),
    );

    // Act & Assert
    for expected_mode in [
        OperatorEscalationFinalityMode::Compensable,
        OperatorEscalationFinalityMode::Terminal,
    ] {
        let params = build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides {
                stage_expected_finality: Some(expected_mode),
                ..OperatorEscalationAcceptanceParamsOverrides::default()
            },
        );
        let outcome = accept_operator_escalation(&deps, params, payload);
        assert_eq!(
            outcome,
            Err(OperatorEscalationCompositionRefusal::FinalityModeMismatch {
                expected_mode,
                declared_mode: OperatorEscalationFinalityMode::Resumable,
            })
        );
    }
} // accept_operator_escalation_refuses_non_resumable_stage_expected_finality_modes

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-RESUMABLE-ORDERING-VIOLATION
/// Contract: accept_operator_escalation refuses a Resumable escalation stage when another refusal-capable stage runs concurrently with or downstream of it.
/// Arrange: Resumable acceptance params with ConcurrentOrLaterRefusalPresent versus StrictlyDownstream counterfactual.
/// Act: invoke accept_operator_escalation on both ordering contexts.
/// Assert: ConcurrentOrLaterRefusalPresent returns Err(ResumableOrderingViolation) while StrictlyDownstream succeeds.
#[test]
fn accept_operator_escalation_refuses_concurrent_or_later_refusal_capable_stages() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides::default(),
    );
    let invalid_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            finality_order_context: Some(
                EscalationFinalityOrderContext::ConcurrentOrLaterRefusalPresent,
            ),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let valid_params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );

    // Act
    let refused = accept_operator_escalation(&deps, invalid_params, payload);
    let admitted = accept_operator_escalation(&deps, valid_params, payload);

    // Assert
    assert_eq!(
        refused,
        Err(OperatorEscalationCompositionRefusal::ResumableOrderingViolation)
    );
    assert!(admitted.is_ok());
} // accept_operator_escalation_refuses_concurrent_or_later_refusal_capable_stages

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION
/// Contract: accept_operator_escalation refuses a MayRepeatAfterCrash member when stage repetition_policy is KeyDeduplicatedOnly and admits it under CrashRepetitionAdmitted.
/// Arrange: MayRepeatAfterCrash member declaration paired with KeyDeduplicatedOnly and CrashRepetitionAdmitted policies.
/// Act: invoke accept_operator_escalation under both policies.
/// Assert: KeyDeduplicatedOnly returns Err(UnadmittedCrashRepetition { identifier: Ipc }) and CrashRepetitionAdmitted returns Ok with crash_repetition MayRepeatAfterCrash.
#[test]
fn accept_operator_escalation_refuses_crash_repeating_member_under_key_deduplicated_only_policy() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides::default(),
    );
    let repeating_decl = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            crash_repetition: Some(EscalationCrashRepetition::MayRepeatAfterCrash),
            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
        },
    );
    let strict_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            declaration: Some(repeating_decl.clone()),
            repetition_policy: Some(EscalationStageRepetitionPolicy::KeyDeduplicatedOnly),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let admitted_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            declaration: Some(repeating_decl),
            repetition_policy: Some(EscalationStageRepetitionPolicy::CrashRepetitionAdmitted),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });

    // Act
    let refused = accept_operator_escalation(&deps, strict_params, payload);
    let admitted = accept_operator_escalation(&deps, admitted_params, payload);

    // Assert
    assert_eq!(
        refused,
        Err(
            OperatorEscalationCompositionRefusal::UnadmittedCrashRepetition {
                identifier: OperatorEscalationIdentifier::Ipc,
            }
        )
    );
    assert_eq!(
        admitted,
        Ok(OperatorEscalationAcceptedForms {
            accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            emitted_receipt_form:
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            finality_mode: OperatorEscalationFinalityMode::Resumable,
            crash_repetition: EscalationCrashRepetition::MayRepeatAfterCrash,
            inherited_output_fields:
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
                    .inherited_field_bindings(),
        })
    );
} // accept_operator_escalation_refuses_crash_repeating_member_under_key_deduplicated_only_policy

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-PLAN-FORM-UNSUPPORTED-BY-MEMBER
/// Contract: accept_operator_escalation refuses stage plan_params whose expected_alert_form is absent from declaration.accepted_incident_alert_forms.
/// Arrange: declaration restricted to HostProcessUnresolvableLease paired with plan_params expecting (CompensationFailure, ChainPq).
/// Act: invoke accept_operator_escalation.
/// Assert: returns Err(PlanFormUnsupportedByMember { identifier: Ipc, expected_form: ChainPqProtocolCompensationAlert }).
#[test]
fn accept_operator_escalation_refuses_plan_params_unsupported_by_member_declaration() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let restricted_decl = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ])),
            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
        },
    );
    let plan_params =
        build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
            expected_incident_kind: Some(OperatorEscalationIncidentKind::CompensationFailure),
            expected_protocol_profile: Some(EscalationProtocolProfile::ChainPq),
        });
    let params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            declaration: Some(restricted_decl),
            plan_params: Some(plan_params),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            ),
            upstream_descriptors: Some(None),
        },
    );

    // Act
    let outcome = accept_operator_escalation(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            OperatorEscalationCompositionRefusal::PlanFormUnsupportedByMember {
                identifier: OperatorEscalationIdentifier::Ipc,
                expected_form:
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            }
        )
    );
} // accept_operator_escalation_refuses_plan_params_unsupported_by_member_declaration

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-SLOT-FORM-UNSUPPORTED-BY-MEMBER
/// Contract: accept_operator_escalation refuses payload.incident_alert_form absent from declaration.accepted_incident_alert_forms even when plan_params are admitted.
/// Arrange: declaration restricted to HostProcessUnresolvableLease, admitted HostOnly UnresolvableLease plan_params, and payload carrying EvmProtocolUnresolvableLease.
/// Act: invoke accept_operator_escalation.
/// Assert: returns Err(SlotFormUnsupportedByMember { slot: IncidentAlert, identifier: Ipc, received_form: EvmProtocolUnresolvableLease }).
#[test]
fn accept_operator_escalation_refuses_slot_alert_form_unsupported_by_member_declaration() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let restricted_decl = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ])),
            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
        },
    );
    let params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            declaration: Some(restricted_decl),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            upstream_descriptors: Some(None),
        },
    );

    // Act
    let outcome = accept_operator_escalation(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            OperatorEscalationCompositionRefusal::SlotFormUnsupportedByMember {
                slot: OperatorEscalationInputSlot::IncidentAlert,
                identifier: OperatorEscalationIdentifier::Ipc,
                received_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            }
        )
    );
} // accept_operator_escalation_refuses_slot_alert_form_unsupported_by_member_declaration

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-SLOT-FORM-DISAGREES-WITH-PLAN
/// Contract: accept_operator_escalation refuses payload.incident_alert_form when accepted by the member declaration but disagreeing with plan_params.expected_alert_form().
/// Arrange: canonical declaration accepting all six forms, plan_params expecting (UnresolvableLease, BaseEvm), and payload carrying ChainPqProtocolUnresolvableLease.
/// Act: invoke accept_operator_escalation.
/// Assert: returns Err(SlotFormDisagreesWithPlan { slot: IncidentAlert, expected_form: EvmProtocolUnresolvableLease, received_form: ChainPqProtocolUnresolvableLease }).
#[test]
fn accept_operator_escalation_refuses_member_supported_slot_alert_form_disagreeing_with_plan_params()
 {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let plan_params =
        build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
            expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
            expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
        });
    let params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            ),
            upstream_descriptors: Some(None),
        },
    );

    // Act
    let outcome = accept_operator_escalation(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            OperatorEscalationCompositionRefusal::SlotFormDisagreesWithPlan {
                slot: OperatorEscalationInputSlot::IncidentAlert,
                expected_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                received_form:
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            }
        )
    );
} // accept_operator_escalation_refuses_member_supported_slot_alert_form_disagreeing_with_plan_params

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS-SUCCESS
/// Contract: accept_operator_escalation computes 1-to-1 OperatorEscalationReceiptFormDescriptor outputs, Resumable finality metadata, and sorted IncidentAlert inheritance bindings across receipt checks (None), HostOnly, BaseEvm, and ChainPq DAG-fold bindings, and every declared_inner_dependencies subset.
/// Arrange: receipt-mode HostProcessCompensationAlert, fold-mode HostProcessUnresolvableLease, BaseEvm EvmProtocolUnresolvableLease with HandshakeKeyCommitmentFormDescriptor/CredentialForm/SignedIntentFormDescriptor, ChainPq ChainPqProtocolCompensationAlert with ClaimVoucherFormDescriptor, default acceptance params, all four OperatorEscalationInnerDependencyKind subsets, and OperatorEscalationAcceptanceFn function-pointer bindings.
/// Act: invoke accept_operator_escalation (via OperatorEscalationAcceptanceFn) across all four profile configurations and all four declared_inner_dependencies subsets, plus mock_accept_operator_escalation on default inputs, and inspect default_params.declaration.declared_inner_dependencies().
/// Assert: every call returns Ok(OperatorEscalationAcceptedForms) with exact 1-to-1 receipt form, Resumable finality, KeyDeduplicated crash repetition, and [IncidentKind, ProtocolProfile] inheritance bindings; default_params.declaration.declared_inner_dependencies() equals OperatorEscalationInnerDependencyKind::ALL; and every declared_inner_dependencies subset returns the same host_fold outcome.
#[test]
fn accept_operator_escalation_computes_output_receipt_forms_across_receipt_and_fold_profiles() {
    // Arrange
    let acceptance_fn: OperatorEscalationAcceptanceFn = accept_operator_escalation;
    let mock_fn: OperatorEscalationAcceptanceFn = mock_accept_operator_escalation;
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let expected_bindings = &[
        EscalationOutputFieldInheritance {
            source_slot: OperatorEscalationInputSlot::IncidentAlert,
            property: EscalationInheritedProperty::IncidentKind,
        },
        EscalationOutputFieldInheritance {
            source_slot: OperatorEscalationInputSlot::IncidentAlert,
            property: EscalationInheritedProperty::ProtocolProfile,
        },
    ];
    let host_receipt_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(
                        OperatorEscalationIncidentKind::CompensationFailure,
                    ),
                    expected_protocol_profile: Some(EscalationProtocolProfile::HostOnly),
                },
            )),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let host_receipt_payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            ),
            upstream_descriptors: Some(None),
        },
    );
    let evm_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
                    expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
                },
            )),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let evm_payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides {
                    caip2_namespace: Some(Some(Caip2ChainNamespace::Eip155)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                    entitlement_form: Some(Some(EntitlementIdFormDescriptor::EvmUint256)),
                    handshake_key_commitment_form: Some(Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    )),
                    credential_form: Some(Some(CredentialForm::C12MpCat5Asset)),
                    signed_intent_form: Some(Some(SignedIntentFormDescriptor::EvmEip712)),
                    claim_voucher_form: Some(None),
                    ..EscalationUpstreamDescriptorBindingsOverrides::default()
                },
            ))),
        },
    );
    let pq_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(
                        OperatorEscalationIncidentKind::CompensationFailure,
                    ),
                    expected_protocol_profile: Some(EscalationProtocolProfile::ChainPq),
                },
            )),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let pq_payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            ),
            upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides {
                    key_scope_kind: Some(Some(IdempotencyScopeKind::SagaCompensation)),
                    durable_job_state: Some(Some(EscalatedDurableJobState::CompensationHalted)),
                    custodied_secret_form: Some(Some(SecretFormDescriptor::PostQuantumAnchorKey {
                        declared_byte_length: 64,
                    })),
                    custodied_single_use_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: 128,
                        },
                    })),
                    content_commitment_root_form: Some(Some(MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    })),
                    caip2_namespace: Some(Some(Caip2ChainNamespace::ChainPq)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
                    entitlement_form: Some(Some(EntitlementIdFormDescriptor::ProtocolBytes64)),
                    handshake_key_commitment_form: Some(Some(
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                    )),
                    credential_form: Some(Some(CredentialForm::AlternativeDDualEntitlement)),
                    signed_intent_form: Some(None),
                    claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::PqPureMlDsa87)),
                },
            ))),
        },
    );

    // Act
    let host_fold = acceptance_fn(
        &deps,
        build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides::default(),
        ),
        build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides::default(),
        ),
    );
    let mock_result = mock_fn(
        &deps,
        build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides::default(),
        ),
        build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides::default(),
        ),
    );
    let host_receipt = acceptance_fn(&deps, host_receipt_params, host_receipt_payload);
    let evm_fold = acceptance_fn(&deps, evm_params, evm_payload);
    let pq_fold = acceptance_fn(&deps, pq_params, pq_payload);

    // Assert
    assert_eq!(host_fold, mock_result);
    assert_eq!(
        host_fold,
        Ok(OperatorEscalationAcceptedForms {
            accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            emitted_receipt_form:
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            finality_mode: OperatorEscalationFinalityMode::Resumable,
            crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
            inherited_output_fields: expected_bindings,
        })
    );
    assert_eq!(
        host_receipt,
        Ok(OperatorEscalationAcceptedForms {
            accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            emitted_receipt_form:
                OperatorEscalationReceiptFormDescriptor::HostCompensationAlertDispatched,
            finality_mode: OperatorEscalationFinalityMode::Resumable,
            crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
            inherited_output_fields: expected_bindings,
        })
    );
    assert_eq!(
        evm_fold,
        Ok(OperatorEscalationAcceptedForms {
            accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            emitted_receipt_form:
                OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
            finality_mode: OperatorEscalationFinalityMode::Resumable,
            crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
            inherited_output_fields: expected_bindings,
        })
    );
    assert_eq!(
        pq_fold,
        Ok(OperatorEscalationAcceptedForms {
            accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            emitted_receipt_form:
                OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched,
            finality_mode: OperatorEscalationFinalityMode::Resumable,
            crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
            inherited_output_fields: expected_bindings,
        })
    );
    let default_params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );
    assert_eq!(
        default_params.declaration.declared_inner_dependencies(),
        &BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)
    );
    for inner_deps in [
        BTreeSet::new(),
        BTreeSet::from([OperatorEscalationInnerDependencyKind::IdempotencyStore]),
        BTreeSet::from([OperatorEscalationInnerDependencyKind::ProcessClock]),
        BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL),
    ] {
        let decl = build_operator_escalation_member_declaration(
            OperatorEscalationMemberDeclarationParamsOverrides {
                declared_inner_dependencies: Some(inner_deps),
                ..OperatorEscalationMemberDeclarationParamsOverrides::default()
            },
        );
        let outcome = acceptance_fn(
            &deps,
            build_operator_escalation_acceptance_params(
                OperatorEscalationAcceptanceParamsOverrides {
                    declaration: Some(decl),
                    ..OperatorEscalationAcceptanceParamsOverrides::default()
                },
            ),
            build_operator_escalation_acceptance_payload(
                OperatorEscalationAcceptancePayloadOverrides::default(),
            ),
        );
        assert_eq!(outcome, host_fold);
    }
} // accept_operator_escalation_computes_output_receipt_forms_across_receipt_and_fold_profiles
