//! Unit tests covering `XA-02` presence-slot checks and slot-inheritance compatibility for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeFormDescriptor, IpcInheritedPropertyKind,
    IpcMemberDeclarationConstructorParamsOverrides, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier,
    IpcSlotInheritanceRuleOverrides, MAX_PRESENCE_NONCE_BYTES, MIN_PRESENCE_NONCE_BYTES,
    build_ipc_member_declaration, build_ipc_slot_inheritance_rule,
};

use super::{
    IpcAcceptanceDepsOverrides, IpcAcceptanceParamsOverrides, IpcAcceptancePayloadOverrides,
    IpcCompositionRefusal, accept_ipc_forms, build_ipc_acceptance_deps,
    build_ipc_acceptance_params, build_ipc_acceptance_payload,
};

/// Covers: XA-02, BRANCH-UNEXPECTED-PRESENCE-SLOTS-WITHOUT-ESCALATION
/// Contract: non-presence frames carrying PresenceNonce or PresenceReceipt return UnexpectedPresenceSlotForTier inspecting PresenceNonce ahead of PresenceReceipt.
/// Arrange: table covering AnyLocalCaller and ControlPrincipal frames paired with both slots, nonce only, and receipt only.
/// Act: invoke accept_ipc_forms for each unexpected-presence row.
/// Assert: each row returns Err(UnexpectedPresenceSlotForTier) reporting PresenceNonce when present and PresenceReceipt otherwise.
#[test]
fn accept_ipc_forms_refuses_unexpected_presence_slots_without_escalation() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let bound = params.plan_params.frame_bound();
    let any_local_inbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let control_inbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: false,
    };
    let cases = [
        (
            "any_local_with_both_reports_nonce_first",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(any_local_inbound),
                caller_principal_form: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                ..Default::default()
            }),
            IpcCompositionRefusal::UnexpectedPresenceSlotForTier {
                slot: IpcSlotIdentifier::PresenceNonce,
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            },
        ),
        (
            "any_local_with_receipt_only_reports_receipt",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(any_local_inbound),
                caller_principal_form: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                presence_nonce_form: Some(None),
                ..Default::default()
            }),
            IpcCompositionRefusal::UnexpectedPresenceSlotForTier {
                slot: IpcSlotIdentifier::PresenceReceipt,
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            },
        ),
        (
            "control_principal_with_nonce_only_reports_nonce",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(control_inbound),
                presence_receipt_form: Some(None),
                ..Default::default()
            }),
            IpcCompositionRefusal::UnexpectedPresenceSlotForTier {
                slot: IpcSlotIdentifier::PresenceNonce,
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
            },
        ),
    ];

    // Act & Assert
    for (case_name, payload, expected) in cases {
        let result = accept_ipc_forms(&deps, params.clone(), payload);
        assert_eq!(result, Err(expected), "case {case_name} mismatch");
    }
} // accept_ipc_forms_refuses_unexpected_presence_slots_without_escalation

/// Covers: XA-02, XA-09, BRANCH-MISSING-PRESENCE-SLOTS-FOR-ESCALATION
/// Contract: ControlPrincipalWithLocalPresence frames omitting PresenceNonce or PresenceReceipt return MissingPresenceSlotForEscalation reporting PresenceNonce ahead of PresenceReceipt.
/// Arrange: table omitting both presence slots, only PresenceNonce, and only PresenceReceipt.
/// Act: invoke accept_ipc_forms for each missing-slot row.
/// Assert: each row returns Err(MissingPresenceSlotForEscalation) naming the deterministic first missing slot.
#[test]
fn accept_ipc_forms_refuses_missing_presence_slots_for_escalation() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let cases = [
        (
            "both_missing_reports_nonce_first",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(None),
                presence_receipt_form: Some(None),
                ..Default::default()
            }),
            IpcSlotIdentifier::PresenceNonce,
        ),
        (
            "nonce_missing_reports_nonce",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(None),
                ..Default::default()
            }),
            IpcSlotIdentifier::PresenceNonce,
        ),
        (
            "receipt_missing_reports_receipt",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_receipt_form: Some(None),
                ..Default::default()
            }),
            IpcSlotIdentifier::PresenceReceipt,
        ),
    ];

    // Act & Assert
    for (case_name, payload, missing_slot) in cases {
        let result = accept_ipc_forms(&deps, params.clone(), payload);
        assert_eq!(
            result,
            Err(IpcCompositionRefusal::MissingPresenceSlotForEscalation { missing_slot }),
            "case {case_name} mismatch"
        );
    }
} // accept_ipc_forms_refuses_missing_presence_slots_for_escalation

/// Covers: IC-05, XA-02, BRANCH-UNACCEPTED-PRESENCE-NONCE-FORM, BRANCH-UNACCEPTED-PRESENCE-RECEIPT-FORM
/// Contract: presence_nonce_form or presence_receipt_form absent from declaration's accepted sets returns UnacceptedPresenceNonceForm or UnacceptedPresenceReceiptForm.
/// Arrange: table pairing an unaccepted 64-byte nonce form and an unaccepted PlatformNativePrompt receipt form against the default declaration.
/// Act: invoke accept_ipc_forms for both unaccepted presence-slot rows.
/// Assert: nonce row returns UnacceptedPresenceNonceForm and receipt row returns UnacceptedPresenceReceiptForm.
#[test]
fn accept_ipc_forms_refuses_unaccepted_presence_nonce_and_receipt_forms() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let unaccepted_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MAX_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let unaccepted_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let cases = [
        (
            "BRANCH-UNACCEPTED-PRESENCE-NONCE-FORM",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(unaccepted_nonce)),
                ..Default::default()
            }),
            IpcCompositionRefusal::UnacceptedPresenceNonceForm {
                nonce_form: unaccepted_nonce,
            },
        ),
        (
            "BRANCH-UNACCEPTED-PRESENCE-RECEIPT-FORM",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_receipt_form: Some(Some(unaccepted_receipt)),
                ..Default::default()
            }),
            IpcCompositionRefusal::UnacceptedPresenceReceiptForm {
                receipt_form: unaccepted_receipt,
            },
        ),
    ];

    // Act & Assert
    for (case_name, payload, expected) in cases {
        let result = accept_ipc_forms(&deps, params.clone(), payload);
        assert_eq!(result, Err(expected), "case {case_name} mismatch");
    }
} // accept_ipc_forms_refuses_unaccepted_presence_nonce_and_receipt_forms

/// Covers: IC-05, XA-02, XA-09, BRANCH-PRESENCE-SURFACE-DISAGREEMENT, BRANCH-UNADMITTED-PRESENCE-SURFACE, BRANCH-PRESENCE-TTL-EXCEEDS-PLAN
/// Contract: accepted presence forms must agree on confirmation surface, appear in plan_params.required_presence_surfaces(), and keep nonce max_ttl_millis <= plan_params.presence_ttl_millis().
/// Arrange: declaration accepting both surfaces and a 60s nonce paired with plan_params admitting only DaemonDesktopDialog with 30s TTL; table exercising surface disagreement, unadmitted surface, and TTL excess.
/// Act: invoke accept_ipc_forms for each row.
/// Assert: rows return PresenceSurfaceDisagreement, UnadmittedPresenceSurface, and PresenceNonceTtlExceedsPlanLimit respectively.
#[test]
fn accept_ipc_forms_refuses_presence_surface_and_ttl_violations() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let desktop_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let native_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let long_ttl_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 60_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let desktop_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let native_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            accepted_presence_nonce_forms: Some(BTreeSet::from([
                desktop_nonce,
                native_nonce,
                long_ttl_nonce,
            ])),
            accepted_presence_receipt_forms: Some(BTreeSet::from([
                desktop_receipt,
                native_receipt,
            ])),
            ..Default::default()
        });
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let cases = [
        (
            "BRANCH-PRESENCE-SURFACE-DISAGREEMENT",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(desktop_nonce)),
                presence_receipt_form: Some(Some(native_receipt)),
                ..Default::default()
            }),
            IpcCompositionRefusal::PresenceSurfaceDisagreement {
                nonce_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                receipt_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
            },
        ),
        (
            "BRANCH-UNADMITTED-PRESENCE-SURFACE",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(native_nonce)),
                presence_receipt_form: Some(Some(native_receipt)),
                ..Default::default()
            }),
            IpcCompositionRefusal::UnadmittedPresenceSurface {
                surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
            },
        ),
        (
            "BRANCH-PRESENCE-TTL-EXCEEDS-PLAN",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(long_ttl_nonce)),
                presence_receipt_form: Some(Some(desktop_receipt)),
                ..Default::default()
            }),
            IpcCompositionRefusal::PresenceNonceTtlExceedsPlanLimit {
                nonce_max_ttl_millis: 60_000,
                plan_ttl_millis: 30_000,
            },
        ),
    ];

    // Act & Assert
    for (case_name, payload, expected) in cases {
        let result = accept_ipc_forms(&deps, params.clone(), payload);
        assert_eq!(result, Err(expected), "case {case_name} mismatch");
    }
} // accept_ipc_forms_refuses_presence_surface_and_ttl_violations

/// Covers: IC-05, XA-02, XA-09, BRANCH-PRESENCE-PRINCIPAL-FORM-MISMATCH
/// Contract: PresenceNonce and PresenceReceipt principal forms must match caller_principal_form.principal_form(), checking PresenceNonce ahead of PresenceReceipt.
/// Arrange: declaration accepting both EvmBytes20 and ProtocolBytes64 presence forms; table testing nonce-only mismatch, both mismatched, and receipt-only mismatch against an EvmBytes20 caller.
/// Act: invoke accept_ipc_forms for each cross-bound principal-form row.
/// Assert: rows return PrincipalFormMismatch naming PresenceNonce when nonce mismatches and PresenceReceipt when only receipt mismatches.
#[test]
fn accept_ipc_forms_refuses_presence_principal_form_mismatch_checking_nonce_before_receipt() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let evm_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let pq_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let evm_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let pq_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            accepted_presence_nonce_forms: Some(BTreeSet::from([evm_nonce, pq_nonce])),
            accepted_presence_receipt_forms: Some(BTreeSet::from([evm_receipt, pq_receipt])),
            ..Default::default()
        });
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let cases = [
        (
            "nonce_mismatch_only",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(pq_nonce)),
                presence_receipt_form: Some(Some(evm_receipt)),
                ..Default::default()
            }),
            IpcSlotIdentifier::PresenceNonce,
        ),
        (
            "both_mismatch_reports_nonce_first",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(pq_nonce)),
                presence_receipt_form: Some(Some(pq_receipt)),
                ..Default::default()
            }),
            IpcSlotIdentifier::PresenceNonce,
        ),
        (
            "receipt_mismatch_only",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(evm_nonce)),
                presence_receipt_form: Some(Some(pq_receipt)),
                ..Default::default()
            }),
            IpcSlotIdentifier::PresenceReceipt,
        ),
    ];

    // Act & Assert
    for (case_name, payload, slot) in cases {
        let result = accept_ipc_forms(&deps, params.clone(), payload);
        assert_eq!(
            result,
            Err(IpcCompositionRefusal::PrincipalFormMismatch {
                slot,
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
            "case {case_name} mismatch"
        );
    }
} // accept_ipc_forms_refuses_presence_principal_form_mismatch_checking_nonce_before_receipt

/// Covers: IC-05, BRANCH-INCOMPATIBLE-INHERITANCE-RULE
/// Contract: accept_ipc_forms inspects output_inheritance_rules in ascending BTreeSet order and refuses the lowest-ordered rule outside the closed valid slot-property pairings.
/// Arrange: table covering incompatible rules for every IpcInheritedPropertyKind, conditional CorrelationIdentity rules on non-presence calls, and ascending BTreeSet precedence when two incompatible rules exist.
/// Act: invoke accept_ipc_forms for each incompatible-rule row.
/// Assert: each row returns Err(IncompatibleSlotInheritanceRule { rule }) naming the exact lowest-ordered incompatible rule.
#[test]
fn accept_ipc_forms_refuses_incompatible_inheritance_rules_in_ascending_order() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let base_params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let bound = base_params.plan_params.frame_bound();
    let non_presence_payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
        inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound: bound,
            authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            requires_idempotency_key: false,
        }),
        caller_principal_form: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
        presence_nonce_form: Some(None),
        presence_receipt_form: Some(None),
    });
    let presence_payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides::default());

    let bad_frame_size = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::PresenceReceipt),
        source_slot: Some(IpcSlotIdentifier::InboundFrame),
        inherited_property: Some(IpcInheritedPropertyKind::FrameSizeBound),
    });
    let bad_authority_tier = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::PresenceReceipt),
        source_slot: Some(IpcSlotIdentifier::CallerPrincipal),
        inherited_property: Some(IpcInheritedPropertyKind::CallerAuthorityTier),
    });
    let bad_principal_form = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::OutboundFrame),
        source_slot: Some(IpcSlotIdentifier::CallerPrincipal),
        inherited_property: Some(IpcInheritedPropertyKind::PrincipalIdentityForm),
    });
    let bad_presence_surface = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::OutboundFrame),
        source_slot: Some(IpcSlotIdentifier::PresenceNonce),
        inherited_property: Some(IpcInheritedPropertyKind::PresenceConfirmationSurface),
    });
    let corr_from_nonce = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::OutboundFrame),
        source_slot: Some(IpcSlotIdentifier::PresenceNonce),
        inherited_property: Some(IpcInheritedPropertyKind::CorrelationIdentity),
    });
    let corr_from_receipt = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::OutboundFrame),
        source_slot: Some(IpcSlotIdentifier::PresenceReceipt),
        inherited_property: Some(IpcInheritedPropertyKind::CorrelationIdentity),
    });

    let cases = [
        (
            "frame_size_on_presence_receipt",
            BTreeSet::from([bad_frame_size]),
            presence_payload,
            bad_frame_size,
        ),
        (
            "authority_tier_on_presence_receipt",
            BTreeSet::from([bad_authority_tier]),
            presence_payload,
            bad_authority_tier,
        ),
        (
            "principal_form_on_outbound_frame",
            BTreeSet::from([bad_principal_form]),
            presence_payload,
            bad_principal_form,
        ),
        (
            "presence_surface_on_outbound_frame",
            BTreeSet::from([bad_presence_surface]),
            presence_payload,
            bad_presence_surface,
        ),
        (
            "correlation_from_absent_nonce_on_non_presence",
            BTreeSet::from([corr_from_nonce]),
            non_presence_payload,
            corr_from_nonce,
        ),
        (
            "correlation_from_absent_receipt_on_non_presence",
            BTreeSet::from([corr_from_receipt]),
            non_presence_payload,
            corr_from_receipt,
        ),
        (
            "ascending_order_picks_presence_receipt_before_outbound_frame",
            BTreeSet::from([bad_principal_form, bad_frame_size]),
            presence_payload,
            bad_frame_size,
        ),
    ];

    // Act & Assert
    for (case_name, rules, payload, expected_rule) in cases {
        let declaration =
            build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
                output_inheritance_rules: Some(rules),
                ..Default::default()
            });
        let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
            declaration: Some(declaration),
            ..Default::default()
        });
        let result = accept_ipc_forms(&deps, params, payload);
        assert_eq!(
            result,
            Err(IpcCompositionRefusal::IncompatibleSlotInheritanceRule {
                rule: expected_rule,
            }),
            "case {case_name} mismatch"
        );
    }
} // accept_ipc_forms_refuses_incompatible_inheritance_rules_in_ascending_order
