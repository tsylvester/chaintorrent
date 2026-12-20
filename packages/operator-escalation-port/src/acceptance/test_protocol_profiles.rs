//! Unit tests for protocol-profile anchor and replay-witness composition refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIncidentKind, OperatorEscalationPlanParamsOverrides,
    build_operator_escalation_plan_params,
};

use super::{
    EscalationUpstreamDescriptorBindingsOverrides, OperatorEscalationAcceptanceDepsOverrides,
    OperatorEscalationAcceptanceParamsOverrides, OperatorEscalationAcceptancePayloadOverrides,
    OperatorEscalationCompositionRefusal, accept_operator_escalation,
    build_escalation_upstream_descriptor_bindings, build_operator_escalation_acceptance_deps,
    build_operator_escalation_acceptance_params, build_operator_escalation_acceptance_payload,
};

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-HOST-PROFILE-FORBIDS-PROTOCOL-ANCHOR
/// Contract: accept_operator_escalation refuses every protocol-anchor upstream descriptor field when the alert form uses EscalationProtocolProfile::HostOnly.
/// Arrange: HostProcessUnresolvableLease paired individually with each of the seven protocol-anchor fields populated.
/// Act: invoke accept_operator_escalation for each populated protocol-anchor field on HostOnly.
/// Assert: every call returns Err(ProtocolAnchorForbiddenOnHostProfile { alert_form: HostProcessUnresolvableLease }).
#[test]
fn accept_operator_escalation_refuses_any_protocol_anchor_field_on_host_only_profile() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );
    let anchor_variations = [
        build_escalation_upstream_descriptor_bindings(
            EscalationUpstreamDescriptorBindingsOverrides {
                caip2_namespace: Some(Some(Caip2ChainNamespace::Eip155)),
                ..EscalationUpstreamDescriptorBindingsOverrides::default()
            },
        ),
        build_escalation_upstream_descriptor_bindings(
            EscalationUpstreamDescriptorBindingsOverrides {
                principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                ..EscalationUpstreamDescriptorBindingsOverrides::default()
            },
        ),
        build_escalation_upstream_descriptor_bindings(
            EscalationUpstreamDescriptorBindingsOverrides {
                entitlement_form: Some(Some(EntitlementIdFormDescriptor::EvmUint256)),
                ..EscalationUpstreamDescriptorBindingsOverrides::default()
            },
        ),
        build_escalation_upstream_descriptor_bindings(
            EscalationUpstreamDescriptorBindingsOverrides {
                handshake_key_commitment_form: Some(Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                )),
                ..EscalationUpstreamDescriptorBindingsOverrides::default()
            },
        ),
        build_escalation_upstream_descriptor_bindings(
            EscalationUpstreamDescriptorBindingsOverrides {
                credential_form: Some(Some(CredentialForm::C12MpCat5Asset)),
                ..EscalationUpstreamDescriptorBindingsOverrides::default()
            },
        ),
        build_escalation_upstream_descriptor_bindings(
            EscalationUpstreamDescriptorBindingsOverrides {
                signed_intent_form: Some(Some(SignedIntentFormDescriptor::EvmEip712)),
                ..EscalationUpstreamDescriptorBindingsOverrides::default()
            },
        ),
        build_escalation_upstream_descriptor_bindings(
            EscalationUpstreamDescriptorBindingsOverrides {
                claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
                ..EscalationUpstreamDescriptorBindingsOverrides::default()
            },
        ),
    ];

    // Act & Assert
    for bindings in anchor_variations {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(bindings)),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params.clone(), payload),
            Err(
                OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile {
                    alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_any_protocol_anchor_field_on_host_only_profile

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-CHAIN-NAMESPACE-PROFILE-MISMATCH
/// Contract: accept_operator_escalation refuses cross-chain CAIP-2 namespace bindings between BaseEvm (Eip155) and ChainPq (ChainPq) profiles.
/// Arrange: EvmProtocolUnresolvableLease with ChainPq namespace and ChainPqProtocolUnresolvableLease with Eip155 namespace.
/// Act: invoke accept_operator_escalation on both cross-profile CAIP-2 configurations.
/// Assert: returns Err(ChainNamespaceProfileMismatch) naming the profile, expected_namespace, and actual_namespace.
#[test]
fn accept_operator_escalation_refuses_cross_profile_caip2_chain_namespaces() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let cases = [
        (
            EscalationProtocolProfile::BaseEvm,
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            Caip2ChainNamespace::Eip155,
            Caip2ChainNamespace::ChainPq,
        ),
        (
            EscalationProtocolProfile::ChainPq,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            Caip2ChainNamespace::ChainPq,
            Caip2ChainNamespace::Eip155,
        ),
    ];

    // Act & Assert
    for (profile, alert_form, expected_namespace, actual_namespace) in cases {
        let params = build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides {
                plan_params: Some(build_operator_escalation_plan_params(
                    OperatorEscalationPlanParamsOverrides {
                        expected_incident_kind: Some(
                            OperatorEscalationIncidentKind::UnresolvableLease,
                        ),
                        expected_protocol_profile: Some(profile),
                    },
                )),
                ..OperatorEscalationAcceptanceParamsOverrides::default()
            },
        );
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                incident_alert_form: Some(alert_form),
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        caip2_namespace: Some(Some(actual_namespace)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params, payload),
            Err(
                OperatorEscalationCompositionRefusal::ChainNamespaceProfileMismatch {
                    profile,
                    expected_namespace,
                    actual_namespace,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_cross_profile_caip2_chain_namespaces

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-PRINCIPAL-FORM-PROFILE-MISMATCH
/// Contract: accept_operator_escalation refuses 20-byte EVM versus 64-byte ChainPq principal form mismatches against the alert protocol profile.
/// Arrange: BaseEvm alert with ProtocolBytes64 principal form and ChainPq alert with EvmBytes20 principal form.
/// Act: invoke accept_operator_escalation on both mismatched principal configurations.
/// Assert: returns Err(PrincipalFormProfileMismatch) with profile, expected_form, and actual_form.
#[test]
fn accept_operator_escalation_refuses_cross_profile_principal_forms() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let cases = [
        (
            EscalationProtocolProfile::BaseEvm,
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
        (
            EscalationProtocolProfile::ChainPq,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
    ];

    // Act & Assert
    for (profile, alert_form, expected_form, actual_form) in cases {
        let params = build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides {
                plan_params: Some(build_operator_escalation_plan_params(
                    OperatorEscalationPlanParamsOverrides {
                        expected_incident_kind: Some(
                            OperatorEscalationIncidentKind::UnresolvableLease,
                        ),
                        expected_protocol_profile: Some(profile),
                    },
                )),
                ..OperatorEscalationAcceptanceParamsOverrides::default()
            },
        );
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                incident_alert_form: Some(alert_form),
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        principal_form: Some(Some(actual_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params, payload),
            Err(
                OperatorEscalationCompositionRefusal::PrincipalFormProfileMismatch {
                    profile,
                    expected_form,
                    actual_form,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_cross_profile_principal_forms

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-ENTITLEMENT-FORM-PROFILE-MISMATCH
/// Contract: accept_operator_escalation refuses EVM uint256 versus ChainPq bytes64 entitlement form mismatches against the alert protocol profile.
/// Arrange: BaseEvm alert with ProtocolBytes64 entitlement form and ChainPq alert with EvmUint256 entitlement form.
/// Act: invoke accept_operator_escalation on both mismatched entitlement configurations.
/// Assert: returns Err(EntitlementFormProfileMismatch) with profile, expected_form, and actual_form.
#[test]
fn accept_operator_escalation_refuses_cross_profile_entitlement_forms() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let cases = [
        (
            EscalationProtocolProfile::BaseEvm,
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            EntitlementIdFormDescriptor::EvmUint256,
            EntitlementIdFormDescriptor::ProtocolBytes64,
        ),
        (
            EscalationProtocolProfile::ChainPq,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::EvmUint256,
        ),
    ];

    // Act & Assert
    for (profile, alert_form, expected_form, actual_form) in cases {
        let params = build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides {
                plan_params: Some(build_operator_escalation_plan_params(
                    OperatorEscalationPlanParamsOverrides {
                        expected_incident_kind: Some(
                            OperatorEscalationIncidentKind::UnresolvableLease,
                        ),
                        expected_protocol_profile: Some(profile),
                    },
                )),
                ..OperatorEscalationAcceptanceParamsOverrides::default()
            },
        );
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                incident_alert_form: Some(alert_form),
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        entitlement_form: Some(Some(actual_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params, payload),
            Err(
                OperatorEscalationCompositionRefusal::EntitlementFormProfileMismatch {
                    profile,
                    expected_form,
                    actual_form,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_cross_profile_entitlement_forms

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-CONFLICTING-REPLAY-WITNESS-FORMS
/// Contract: accept_operator_escalation refuses simultaneous signed_intent_form and claim_voucher_form bindings on protocol profiles.
/// Arrange: EvmProtocolUnresolvableLease carrying both EvmEip712 intent form and BaseDualSigned voucher form.
/// Act: invoke accept_operator_escalation.
/// Assert: returns Err(ConflictingReplayWitnessForms { intent_form: EvmEip712, voucher_form: BaseDualSigned }).
#[test]
fn accept_operator_escalation_refuses_simultaneous_signed_intent_and_claim_voucher_witnesses() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
                    expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
                },
            )),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let payload = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides {
                    signed_intent_form: Some(Some(SignedIntentFormDescriptor::EvmEip712)),
                    claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
                    ..EscalationUpstreamDescriptorBindingsOverrides::default()
                },
            ))),
        },
    );

    // Act
    let outcome = accept_operator_escalation(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            OperatorEscalationCompositionRefusal::ConflictingReplayWitnessForms {
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            }
        )
    );
} // accept_operator_escalation_refuses_simultaneous_signed_intent_and_claim_voucher_witnesses

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-SIGNED-INTENT-FORM-PROFILE-MISMATCH
/// Contract: accept_operator_escalation refuses signed_intent_form whose CAIP-2 namespace disagrees with the alert protocol profile.
/// Arrange: BaseEvm alert with PqNativeMlDsa87 intent form and ChainPq alert with EvmEip712 intent form (claim_voucher_form == None).
/// Act: invoke accept_operator_escalation on both mismatched intent-form configurations.
/// Assert: returns Err(SignedIntentFormProfileMismatch) with profile, expected_namespace, and intent_form.
#[test]
fn accept_operator_escalation_refuses_signed_intent_form_disagreeing_with_protocol_profile() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let cases = [
        (
            EscalationProtocolProfile::BaseEvm,
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            Caip2ChainNamespace::Eip155,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ),
        (
            EscalationProtocolProfile::ChainPq,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            Caip2ChainNamespace::ChainPq,
            SignedIntentFormDescriptor::EvmEip712,
        ),
    ];

    // Act & Assert
    for (profile, alert_form, expected_namespace, intent_form) in cases {
        let params = build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides {
                plan_params: Some(build_operator_escalation_plan_params(
                    OperatorEscalationPlanParamsOverrides {
                        expected_incident_kind: Some(
                            OperatorEscalationIncidentKind::UnresolvableLease,
                        ),
                        expected_protocol_profile: Some(profile),
                    },
                )),
                ..OperatorEscalationAcceptanceParamsOverrides::default()
            },
        );
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                incident_alert_form: Some(alert_form),
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        signed_intent_form: Some(Some(intent_form)),
                        claim_voucher_form: Some(None),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params, payload),
            Err(
                OperatorEscalationCompositionRefusal::SignedIntentFormProfileMismatch {
                    profile,
                    expected_namespace,
                    intent_form,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_signed_intent_form_disagreeing_with_protocol_profile

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-CLAIM-VOUCHER-FORM-PROFILE-MISMATCH
/// Contract: accept_operator_escalation refuses claim_voucher_form whose principal_form disagrees with the alert protocol profile.
/// Arrange: BaseEvm alert with PqPureMlDsa87 voucher form and ChainPq alert with BaseDualSigned voucher form (signed_intent_form == None).
/// Act: invoke accept_operator_escalation on both mismatched voucher-form configurations.
/// Assert: returns Err(ClaimVoucherFormProfileMismatch) with profile, expected_principal_form, and voucher_form.
#[test]
fn accept_operator_escalation_refuses_claim_voucher_form_disagreeing_with_protocol_profile() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let cases = [
        (
            EscalationProtocolProfile::BaseEvm,
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            PrincipalIdFormDescriptor::EvmBytes20,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
        ),
        (
            EscalationProtocolProfile::ChainPq,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            ClaimVoucherFormDescriptor::BaseDualSigned,
        ),
    ];

    // Act & Assert
    for (profile, alert_form, expected_principal_form, voucher_form) in cases {
        let params = build_operator_escalation_acceptance_params(
            OperatorEscalationAcceptanceParamsOverrides {
                plan_params: Some(build_operator_escalation_plan_params(
                    OperatorEscalationPlanParamsOverrides {
                        expected_incident_kind: Some(
                            OperatorEscalationIncidentKind::UnresolvableLease,
                        ),
                        expected_protocol_profile: Some(profile),
                    },
                )),
                ..OperatorEscalationAcceptanceParamsOverrides::default()
            },
        );
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                incident_alert_form: Some(alert_form),
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        signed_intent_form: Some(None),
                        claim_voucher_form: Some(Some(voucher_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params, payload),
            Err(
                OperatorEscalationCompositionRefusal::ClaimVoucherFormProfileMismatch {
                    profile,
                    expected_principal_form,
                    voucher_form,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_claim_voucher_form_disagreeing_with_protocol_profile
