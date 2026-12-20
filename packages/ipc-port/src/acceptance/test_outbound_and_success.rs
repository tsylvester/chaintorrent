//! Unit tests covering outbound frame resolution failures and non-presence vs local-presence acceptance success for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcInheritedPropertyKind, IpcMemberDeclarationConstructorParamsOverrides,
    IpcOperationIdentifier, IpcPlanParametersConstructorParamsOverrides,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier, IpcSlotInheritanceRuleOverrides,
    IpcSupplyChainThreatKind, MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
    build_ipc_member_declaration, build_ipc_plan_parameters, build_ipc_slot_inheritance_rule,
};

use super::{
    AcceptIpcFormsFn, IpcAcceptanceDepsOverrides, IpcAcceptanceParamsOverrides,
    IpcAcceptancePayloadOverrides, IpcAcceptedFormsOverrides, IpcCompositionRefusal,
    accept_ipc_forms, build_ipc_acceptance_deps, build_ipc_acceptance_params,
    build_ipc_acceptance_payload, build_ipc_accepted_forms, mock_accept_ipc_forms,
};

/// Covers: IC-05, XA-01, BRANCH-NO-MATCHING-OUTBOUND-FRAME-FORM, BRANCH-OUTBOUND-FRAME-EXCEEDS-DECLARED-CEILING, BRANCH-UNSATISFIED-OUTBOUND-INHERITANCE-RULE, BRANCH-AMBIGUOUS-OUTBOUND-FRAME-FORM
/// Contract: outbound frame resolution enforces tier/idempotency matching, declared ceiling bounds (reporting lowest-ordered offending candidate), active OutboundFrame inheritance rules, and uniqueness.
/// Arrange: four declarations exercising no-match, ceiling-exceeded (with two oversized candidates), unsatisfied FrameSizeBound inheritance rule, and ambiguous two-candidate resolution.
/// Act: invoke accept_ipc_forms on each outbound-resolution failure case.
/// Assert: each row returns its exact expected IpcCompositionRefusal variant.
#[test]
fn accept_ipc_forms_refuses_outbound_matching_ceiling_inheritance_and_ambiguity_failures() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let plan_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 64,
    };
    let smaller_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 32_768,
        max_outbound_frame_bytes: 32_768,
        max_inbound_queue_depth: 32,
    };
    let oversized_queue_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 128,
    };
    let oversized_outbound_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 131_072,
        max_inbound_queue_depth: 64,
    };
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides::default());

    let no_match_decl =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: plan_bound,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
            ])),
            ..Default::default()
        });

    let ceiling_exceeded_decl =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: oversized_outbound_bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: oversized_queue_bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
            ])),
            ..Default::default()
        });

    let frame_size_rule = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::OutboundFrame),
        source_slot: Some(IpcSlotIdentifier::InboundFrame),
        inherited_property: Some(IpcInheritedPropertyKind::FrameSizeBound),
    });
    let unsatisfied_rule_decl =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: smaller_bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
            ])),
            output_inheritance_rules: Some(BTreeSet::from([frame_size_rule])),
            ..Default::default()
        });

    let ambiguous_decl =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: smaller_bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: plan_bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
            ])),
            ..Default::default()
        });

    let cases = [
        (
            "BRANCH-NO-MATCHING-OUTBOUND-FRAME-FORM",
            no_match_decl,
            IpcCompositionRefusal::NoMatchingOutboundFrameForm {
                authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                requires_idempotency_key: true,
            },
        ),
        (
            "BRANCH-OUTBOUND-FRAME-EXCEEDS-DECLARED-CEILING",
            ceiling_exceeded_decl,
            IpcCompositionRefusal::OutboundFrameExceedsDeclaredCeiling {
                candidate_frame_bound: oversized_queue_bound,
                ceiling_frame_bound: plan_bound,
            },
        ),
        (
            "BRANCH-UNSATISFIED-OUTBOUND-INHERITANCE-RULE",
            unsatisfied_rule_decl,
            IpcCompositionRefusal::UnsatisfiedSlotInheritanceRule {
                rule: frame_size_rule,
            },
        ),
        (
            "BRANCH-AMBIGUOUS-OUTBOUND-FRAME-FORM",
            ambiguous_decl,
            IpcCompositionRefusal::AmbiguousOutboundFrameForm { candidate_count: 2 },
        ),
    ];

    // Act & Assert
    for (case_name, declaration, expected) in cases {
        let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
            declaration: Some(declaration),
            ..Default::default()
        });
        let result = accept_ipc_forms(&deps, params, payload);
        assert_eq!(result, Err(expected), "case {case_name} mismatch");
    }
} // accept_ipc_forms_refuses_outbound_matching_ceiling_inheritance_and_ambiguity_failures

/// Covers: IC-05, XA-01, XA-02, XA-09, BRANCH-ACCEPT-NON-PRESENCE-SUCCESS
/// Contract: non-presence calls for AnyLocalCaller and ControlPrincipal (including ControlPrincipalTokenFile) return Ok(IpcAcceptedForms) with None presence fields, active OutboundFrame inheritance rules alone, and exact idempotency-scope policy.
/// Arrange: table with a read-only PackageCallerOnly call and a mutating ControlPrincipalTokenFile call (ProtocolBytes64, VerificationSecret).
/// Act: invoke accept_ipc_forms for both non-presence rows.
/// Assert: each row returns Ok equal to the full expected IpcAcceptedForms record.
#[test]
fn accept_ipc_forms_accepts_non_presence_requests_across_package_and_token_file_callers() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 64,
    };
    let outbound_corr_rule =
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides::default());
    let receipt_principal_rule = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::PresenceReceipt),
        source_slot: Some(IpcSlotIdentifier::CallerPrincipal),
        inherited_property: Some(IpcInheritedPropertyKind::PrincipalIdentityForm),
    });
    let outbound_tier_from_caller =
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
            output_slot: Some(IpcSlotIdentifier::OutboundFrame),
            source_slot: Some(IpcSlotIdentifier::CallerPrincipal),
            inherited_property: Some(IpcInheritedPropertyKind::CallerAuthorityTier),
        });

    let pkg_inbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let pkg_outbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };

    let token_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let pq_token_principal = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        token_secret_form,
        allows_local_presence_escalation: false,
    };
    let ctrl_inbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: true,
    };
    let ctrl_outbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: true,
    };
    let ctrl_decl = build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
        member_id: Some(IpcIdentifier::NamedPipe),
        accepted_principal_forms: Some(BTreeSet::from([pq_token_principal])),
        accepted_presence_nonce_forms: Some(BTreeSet::new()),
        accepted_presence_receipt_forms: Some(BTreeSet::new()),
        emitted_outbound_frame_forms: Some(BTreeSet::from([ctrl_outbound])),
        output_inheritance_rules: Some(BTreeSet::from([
            outbound_corr_rule,
            outbound_tier_from_caller,
            receipt_principal_rule,
        ])),
        ..Default::default()
    });
    let ctrl_plan = build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        ..Default::default()
    });

    let cases = [
        (
            "package_caller_read_only",
            build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default()),
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(pkg_inbound),
                caller_principal_form: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                presence_nonce_form: Some(None),
                presence_receipt_form: Some(None),
            }),
            build_ipc_accepted_forms(IpcAcceptedFormsOverrides {
                accepted_inbound_frame_form: Some(pkg_inbound),
                accepted_caller_principal_form: Some(
                    IpcControlPrincipalFormDescriptor::PackageCallerOnly,
                ),
                accepted_principal_id_form: Some(None),
                accepted_token_secret_form: Some(None),
                accepted_presence_nonce_form: Some(None),
                accepted_presence_nonce_single_use_form: Some(None),
                accepted_presence_receipt_form: Some(None),
                accepted_presence_surface: Some(None),
                emitted_outbound_frame_form: Some(pkg_outbound),
                admitted_operations: Some(BTreeSet::from([IpcOperationIdentifier::PackageResolve])),
                admitted_idempotency_scopes: Some(BTreeSet::new()),
                verified_inheritance_rules: Some(BTreeSet::from([outbound_corr_rule])),
                ..Default::default()
            }),
        ),
        (
            "control_principal_token_file_mutating",
            build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
                selected_member: Some(IpcIdentifier::NamedPipe),
                declaration: Some(ctrl_decl),
                plan_params: Some(ctrl_plan),
            }),
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(ctrl_inbound),
                caller_principal_form: Some(pq_token_principal),
                presence_nonce_form: Some(None),
                presence_receipt_form: Some(None),
            }),
            build_ipc_accepted_forms(IpcAcceptedFormsOverrides {
                selected_member: Some(IpcIdentifier::NamedPipe),
                accepted_inbound_frame_form: Some(ctrl_inbound),
                accepted_caller_principal_form: Some(pq_token_principal),
                accepted_principal_id_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
                accepted_token_secret_form: Some(Some(token_secret_form)),
                accepted_presence_nonce_form: Some(None),
                accepted_presence_nonce_single_use_form: Some(None),
                accepted_presence_receipt_form: Some(None),
                accepted_presence_surface: Some(None),
                emitted_outbound_frame_form: Some(ctrl_outbound),
                admitted_operations: Some(BTreeSet::from([IpcOperationIdentifier::JobRepair])),
                required_correlation_id_byte_length: Some(CORRELATION_ID_BYTE_LENGTH),
                admitted_idempotency_scopes: Some(BTreeSet::from(IdempotencyScopeKind::ALL)),
                verified_cross_slot_relations: Some(BTreeSet::from(IpcCrossSlotRelation::ALL)),
                verified_inheritance_rules: Some(BTreeSet::from([
                    outbound_corr_rule,
                    outbound_tier_from_caller,
                ])),
                countered_threats: Some(BTreeSet::from(IpcSupplyChainThreatKind::ALL)),
                ..Default::default()
            }),
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected) in cases {
        let result = accept_ipc_forms(&deps, params, payload);
        assert_eq!(result, Ok(expected), "case {case_name} mismatch");
    }
} // accept_ipc_forms_accepts_non_presence_requests_across_package_and_token_file_callers

/// Covers: IC-05, XA-01, XA-02, XA-09, BRANCH-ACCEPT-WITH-LOCAL-PRESENCE-SUCCESS
/// Contract: ControlPrincipalWithLocalPresence calls with aligned token/principal/nonce/receipt forms and active inheritance rules return Ok(IpcAcceptedForms) with derived PublicUnscoped PresenceConfirmationNonce SingleUseFormDescriptor and all active inheritance rules.
/// Arrange: NamedPipe declaration and plan admitting ProtocolBytes64 token-file escalation, PlatformNativePrompt, 64-byte nonce, and OutboundFrame/PresenceReceipt inheritance rules including FrameSizeBound and conditional CorrelationIdentity.
/// Act: invoke accept_ipc_forms with the aligned Chain_PQ local-presence payload.
/// Assert: result equals Ok(expected) with 181-byte PresenceConfirmationNonce SingleUseFormDescriptor, VerificationSecret token form, PlatformNativePrompt surface, and all verified inheritance rules.
#[test]
fn accept_ipc_forms_accepts_local_presence_escalation_for_pq_token_file_principal() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 64,
    };
    let smaller_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 16_384,
        max_outbound_frame_bytes: 16_384,
        max_inbound_queue_depth: 16,
    };
    let token_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 64,
    };
    let pq_token_principal = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        token_secret_form,
        allows_local_presence_escalation: true,
    };
    let pq_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MAX_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 45_000,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        allowed_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let pq_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let inbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        requires_idempotency_key: true,
    };
    let matching_outbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        requires_idempotency_key: true,
    };
    let smaller_outbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: smaller_bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        requires_idempotency_key: true,
    };
    let all_rules = BTreeSet::from([
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
            output_slot: Some(IpcSlotIdentifier::OutboundFrame),
            source_slot: Some(IpcSlotIdentifier::InboundFrame),
            inherited_property: Some(IpcInheritedPropertyKind::FrameSizeBound),
        }),
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
            output_slot: Some(IpcSlotIdentifier::OutboundFrame),
            source_slot: Some(IpcSlotIdentifier::InboundFrame),
            inherited_property: Some(IpcInheritedPropertyKind::CallerAuthorityTier),
        }),
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
            output_slot: Some(IpcSlotIdentifier::OutboundFrame),
            source_slot: Some(IpcSlotIdentifier::PresenceNonce),
            inherited_property: Some(IpcInheritedPropertyKind::CorrelationIdentity),
        }),
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
            output_slot: Some(IpcSlotIdentifier::OutboundFrame),
            source_slot: Some(IpcSlotIdentifier::PresenceReceipt),
            inherited_property: Some(IpcInheritedPropertyKind::CorrelationIdentity),
        }),
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
            output_slot: Some(IpcSlotIdentifier::PresenceReceipt),
            source_slot: Some(IpcSlotIdentifier::PresenceNonce),
            inherited_property: Some(IpcInheritedPropertyKind::PresenceConfirmationSurface),
        }),
        build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
            output_slot: Some(IpcSlotIdentifier::PresenceReceipt),
            source_slot: Some(IpcSlotIdentifier::PresenceNonce),
            inherited_property: Some(IpcInheritedPropertyKind::PrincipalIdentityForm),
        }),
    ]);
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            member_id: Some(IpcIdentifier::NamedPipe),
            accepted_principal_forms: Some(BTreeSet::from([pq_token_principal])),
            accepted_presence_nonce_forms: Some(BTreeSet::from([pq_nonce])),
            accepted_presence_receipt_forms: Some(BTreeSet::from([pq_receipt])),
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                smaller_outbound,
                matching_outbound,
            ])),
            output_inheritance_rules: Some(all_rules.clone()),
            ..Default::default()
        });
    let plan_params = build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides {
        required_presence_surfaces: Some(BTreeSet::from([
            IpcPresenceConfirmationSurface::PlatformNativePrompt,
        ])),
        presence_ttl_millis: Some(Some(60_000)),
        ..Default::default()
    });
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        selected_member: Some(IpcIdentifier::NamedPipe),
        declaration: Some(declaration),
        plan_params: Some(plan_params),
    });
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
        inbound_frame_form: Some(inbound_form),
        caller_principal_form: Some(pq_token_principal),
        presence_nonce_form: Some(Some(pq_nonce)),
        presence_receipt_form: Some(Some(pq_receipt)),
    });
    let expected = build_ipc_accepted_forms(IpcAcceptedFormsOverrides {
        selected_member: Some(IpcIdentifier::NamedPipe),
        accepted_frame_bound: Some(bound),
        accepted_inbound_frame_form: Some(inbound_form),
        accepted_caller_principal_form: Some(pq_token_principal),
        accepted_principal_id_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
        accepted_token_secret_form: Some(Some(token_secret_form)),
        accepted_presence_nonce_form: Some(Some(pq_nonce)),
        accepted_presence_nonce_single_use_form: Some(Some(
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 181,
            },
        )),
        accepted_presence_receipt_form: Some(Some(pq_receipt)),
        accepted_presence_surface: Some(Some(IpcPresenceConfirmationSurface::PlatformNativePrompt)),
        emitted_outbound_frame_form: Some(matching_outbound),
        admitted_operations: Some(BTreeSet::from([IpcOperationIdentifier::IdentityCreate])),
        required_correlation_id_byte_length: Some(CORRELATION_ID_BYTE_LENGTH),
        admitted_idempotency_scopes: Some(BTreeSet::from(IdempotencyScopeKind::ALL)),
        verified_cross_slot_relations: Some(BTreeSet::from(IpcCrossSlotRelation::ALL)),
        verified_inheritance_rules: Some(all_rules),
        countered_threats: Some(BTreeSet::from(IpcSupplyChainThreatKind::ALL)),
    });

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(result, Ok(expected));
} // accept_ipc_forms_accepts_local_presence_escalation_for_pq_token_file_principal

/// Covers: IC-05, XA-01, XA-02, XA-09, BRANCH-ACCEPT-WITH-LOCAL-PRESENCE-SUCCESS
/// Contract: accept_ipc_forms and mock_accept_ipc_forms both conform to AcceptIpcFormsFn and agree on default builder fixtures.
/// Arrange: AcceptIpcFormsFn pointers to both accept_ipc_forms and mock_accept_ipc_forms plus default built deps, params, and payload.
/// Act: invoke both function pointers with identical default fixtures.
/// Assert: both return Ok(build_ipc_accepted_forms(Default::default())).
#[test]
fn mock_and_real_accept_ipc_forms_conform_to_function_pointer_signature() {
    // Arrange
    let real_fn: AcceptIpcFormsFn = accept_ipc_forms;
    let mock_fn: AcceptIpcFormsFn = mock_accept_ipc_forms;
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides::default());
    let expected = build_ipc_accepted_forms(IpcAcceptedFormsOverrides::default());

    // Act
    let real_result = real_fn(&deps, params.clone(), payload);
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(real_result, Ok(expected.clone()));
    assert_eq!(mock_result, Ok(expected));
} // mock_and_real_accept_ipc_forms_conform_to_function_pointer_signature
