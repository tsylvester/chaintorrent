//! Unit tests covering member/plan admission, input descriptor validation, inbound/caller-principal authority gating, and function-mock conformance for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcMemberDeclarationConstructorParamsOverrides, IpcOperationIdentifier,
    IpcPlanParametersConstructorParamsOverrides, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPrincipalAuthMechanism, MAX_CONTROL_AUTH_TOKEN_BYTES,
    MAX_PRE_PARSE_FRAME_BYTES, MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MAX_PRESENCE_NONCE_BYTES,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
    MIN_PRESENCE_NONCE_BYTES, build_ipc_member_declaration, build_ipc_plan_parameters,
};

use super::{
    IpcAcceptanceDepsOverrides, IpcAcceptanceParamsOverrides, IpcAcceptancePayloadOverrides,
    IpcCompositionRefusal, accept_ipc_forms, build_ipc_acceptance_deps,
    build_ipc_acceptance_params, build_ipc_acceptance_payload,
};

/// Covers: IC-05, BRANCH-MEMBER-IDENTIFIER-MISMATCH
/// Contract: when params.selected_member disagrees with params.declaration.member_id(), accept_ipc_forms returns MemberIdentifierMismatch ahead of plan or slot checks.
/// Arrange: default UnixSocket declaration paired with selected_member NamedPipe.
/// Act: invoke accept_ipc_forms with the mismatched member selection.
/// Assert: result equals Err(MemberIdentifierMismatch { selected_member: NamedPipe, declared_member: UnixSocket }).
#[test]
fn accept_ipc_forms_refuses_member_identifier_mismatch() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        selected_member: Some(IpcIdentifier::NamedPipe),
        ..Default::default()
    });
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides::default());

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IpcCompositionRefusal::MemberIdentifierMismatch {
            selected_member: IpcIdentifier::NamedPipe,
            declared_member: IpcIdentifier::UnixSocket,
        })
    );
} // accept_ipc_forms_refuses_member_identifier_mismatch

/// Covers: IC-05, XA-02, BRANCH-UNSUPPORTED-PLAN-OPERATION
/// Contract: when plan_params.allowed_operations() contains operations absent from declaration.supported_operations(), accept_ipc_forms refuses at the lowest-ordered unsupported operation.
/// Arrange: declaration supporting only PackageResolve paired with plan_params allowing PackageResolve, StatusHealth, and IdentityCreate.
/// Act: invoke accept_ipc_forms with the over-scoped plan operations.
/// Assert: result equals Err(UnsupportedPlanOperation { member_id: UnixSocket, operation: StatusHealth }).
#[test]
fn accept_ipc_forms_refuses_lowest_ordered_unsupported_plan_operation() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([IpcOperationIdentifier::PackageResolve])),
            ..Default::default()
        });
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides::default());

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IpcCompositionRefusal::UnsupportedPlanOperation {
            member_id: IpcIdentifier::UnixSocket,
            operation: IpcOperationIdentifier::StatusHealth,
        })
    );
} // accept_ipc_forms_refuses_lowest_ordered_unsupported_plan_operation

/// Covers: IC-05, XA-01, BRANCH-UNACCEPTED-PLAN-FRAME-BOUND
/// Contract: when plan_params.frame_bound() is absent from declaration.accepted_frame_bounds(), accept_ipc_forms returns UnacceptedPlanFrameBound.
/// Arrange: plan_params configured with a 4096-byte frame bound not present in the declaration's accepted_frame_bounds.
/// Act: invoke accept_ipc_forms with the unaccepted plan frame bound.
/// Assert: result equals Err(UnacceptedPlanFrameBound { frame_bound: 4096-byte descriptor }).
#[test]
fn accept_ipc_forms_refuses_unaccepted_plan_frame_bound() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let unaccepted_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 4_096,
        max_outbound_frame_bytes: 4_096,
        max_inbound_queue_depth: 16,
    };
    let plan_params = build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides {
        frame_bound: Some(unaccepted_bound),
        ..Default::default()
    });
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides::default());

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IpcCompositionRefusal::UnacceptedPlanFrameBound {
            frame_bound: unaccepted_bound,
        })
    );
} // accept_ipc_forms_refuses_unaccepted_plan_frame_bound

/// Covers: XA-01, XA-02, BRANCH-INVALID-INPUT-FORM-DESCRIPTOR
/// Contract: accept_ipc_forms validates inbound_frame_form, caller_principal_form, and optional presence_nonce_form in slot order and surfaces IpcDeclarationError intact inside Declaration.
/// Arrange: table of invalid inbound frame bounds, AnyLocalCaller idempotency flag, invalid token material/length, invalid presence nonce length/TTL, and multi-slot precedence cases.
/// Act: invoke accept_ipc_forms for each invalid payload row.
/// Assert: each row returns Err(Declaration(expected_error)) and Error::source() downcasts to expected_error.
#[test]
fn accept_ipc_forms_surfaces_invalid_input_form_descriptors_in_slot_order() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let invalid_inbound_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 128,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 64,
    };
    let invalid_token_kind_principal =
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            token_secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
            },
            allows_local_presence_escalation: true,
        };
    let invalid_token_len_principal =
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            token_secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 16,
            },
            allows_local_presence_escalation: true,
        };
    let invalid_nonce_length = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: 16,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let invalid_nonce_ttl = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 1_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let cases = [
        (
            "inbound_frame_bound_out_of_range",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Inbound,
                    frame_bound: invalid_inbound_bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                }),
                ..Default::default()
            }),
            IpcDeclarationError::FrameBoundOutOfRange {
                direction: IpcFrameDirection::Inbound,
                bound_bytes: 128,
                min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
            },
        ),
        (
            "any_local_caller_idempotency_key_refused",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Inbound,
                    frame_bound: params.plan_params.frame_bound(),
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: true,
                }),
                ..Default::default()
            }),
            IpcDeclarationError::IdempotencyKeyNotPermittedForAnyLocalCaller,
        ),
        (
            "control_token_material_kind_invalid",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                caller_principal_form: Some(invalid_token_kind_principal),
                ..Default::default()
            }),
            IpcDeclarationError::ControlTokenMaterialKindInvalid {
                actual_kind: SecretMaterialKind::WrappingKey,
            },
        ),
        (
            "control_token_length_out_of_range",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                caller_principal_form: Some(invalid_token_len_principal),
                ..Default::default()
            }),
            IpcDeclarationError::ControlTokenLengthOutOfRange {
                declared_bytes: 16,
                min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
            },
        ),
        (
            "presence_nonce_length_out_of_range",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(invalid_nonce_length)),
                ..Default::default()
            }),
            IpcDeclarationError::PresenceNonceLengthOutOfRange {
                declared_bytes: 16,
                min_bytes: MIN_PRESENCE_NONCE_BYTES,
                max_bytes: MAX_PRESENCE_NONCE_BYTES,
            },
        ),
        (
            "presence_nonce_ttl_out_of_range",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                presence_nonce_form: Some(Some(invalid_nonce_ttl)),
                ..Default::default()
            }),
            IpcDeclarationError::PresenceTtlOutOfRange {
                ttl_millis: 1_000,
                min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
                max_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
            },
        ),
        (
            "slot_order_validates_caller_principal_before_presence_nonce",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                caller_principal_form: Some(invalid_token_kind_principal),
                presence_nonce_form: Some(Some(invalid_nonce_length)),
                ..Default::default()
            }),
            IpcDeclarationError::ControlTokenMaterialKindInvalid {
                actual_kind: SecretMaterialKind::WrappingKey,
            },
        ),
    ];

    // Act & Assert
    for (case_name, payload, expected_inner) in cases {
        let result = accept_ipc_forms(&deps, params.clone(), payload);
        assert_eq!(
            result,
            Err(IpcCompositionRefusal::Declaration(expected_inner.clone())),
            "case {case_name}: whole refusal mismatch"
        );
        if let Err(refusal) = result {
            let recovered = refusal
                .source()
                .and_then(|err| err.downcast_ref::<IpcDeclarationError>());
            assert_eq!(
                recovered,
                Some(&expected_inner),
                "case {case_name}: source downcast mismatch"
            );
        }
    }
} // accept_ipc_forms_surfaces_invalid_input_form_descriptors_in_slot_order

/// Covers: XA-01, BRANCH-INBOUND-SLOT-DIRECTION-MISMATCH
/// Contract: presenting an Outbound frame envelope descriptor in the InboundFrame slot returns InboundSlotDirectionMismatch.
/// Arrange: valid Outbound frame envelope descriptor placed in payload.inbound_frame_form.
/// Act: invoke accept_ipc_forms with the outbound-directed inbound slot.
/// Assert: result equals Err(InboundSlotDirectionMismatch { actual_direction: Outbound }).
#[test]
fn accept_ipc_forms_refuses_outbound_direction_in_inbound_slot() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
        inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound: params.plan_params.frame_bound(),
            authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            requires_idempotency_key: true,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IpcCompositionRefusal::InboundSlotDirectionMismatch {
            actual_direction: IpcFrameDirection::Outbound,
        })
    );
} // accept_ipc_forms_refuses_outbound_direction_in_inbound_slot

/// Covers: IC-05, XA-01, BRANCH-INBOUND-FRAME-BOUND-MISMATCH
/// Contract: when inbound_frame_form.frame_bound() differs from plan_params.frame_bound(), accept_ipc_forms returns InboundFrameBoundMismatch.
/// Arrange: inbound_frame_form carrying a 4096-byte frame bound against a 65536-byte plan_params frame bound.
/// Act: invoke accept_ipc_forms with the mismatched inbound frame bound.
/// Assert: result equals Err(InboundFrameBoundMismatch { expected_frame_bound, actual_frame_bound }).
#[test]
fn accept_ipc_forms_refuses_inbound_frame_bound_mismatch() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let expected_frame_bound = params.plan_params.frame_bound();
    let actual_frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 4_096,
        max_outbound_frame_bytes: 4_096,
        max_inbound_queue_depth: 16,
    };
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
        inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound: actual_frame_bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            requires_idempotency_key: true,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IpcCompositionRefusal::InboundFrameBoundMismatch {
            expected_frame_bound,
            actual_frame_bound,
        })
    );
} // accept_ipc_forms_refuses_inbound_frame_bound_mismatch

/// Covers: IC-05, XA-02, BRANCH-UNACCEPTED-CALLER-PRINCIPAL-FORM
/// Contract: when caller_principal_form is absent from declaration.accepted_principal_forms(), accept_ipc_forms returns UnacceptedCallerPrincipalForm.
/// Arrange: ProtocolBytes64 peer-credentials caller principal against default declaration admitting only EvmBytes20.
/// Act: invoke accept_ipc_forms with the unaccepted caller principal form.
/// Assert: result equals Err(UnacceptedCallerPrincipalForm { principal_form }).
#[test]
fn accept_ipc_forms_refuses_unaccepted_caller_principal_form() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides::default());
    let unaccepted_principal = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        allows_local_presence_escalation: true,
    };
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
        caller_principal_form: Some(unaccepted_principal),
        ..Default::default()
    });

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IpcCompositionRefusal::UnacceptedCallerPrincipalForm {
            principal_form: unaccepted_principal,
        })
    );
} // accept_ipc_forms_refuses_unaccepted_caller_principal_form

/// Covers: XA-02, XA-09, BRANCH-INBOUND-TIER-EXCEEDS-CALLER-PRINCIPAL
/// Contract: when inbound_frame_form.authority_tier() exceeds caller_principal_form.max_authority_tier() or auth_mechanism, accept_ipc_forms returns InboundTierExceedsCallerPrincipal.
/// Arrange: table covering PackageCallerOnly calling ControlPrincipal and non-escalating PeerCreds/TokenFile callers requesting ControlPrincipalWithLocalPresence.
/// Act: invoke accept_ipc_forms for each over-privileged inbound request row.
/// Assert: each row returns Err(InboundTierExceedsCallerPrincipal) naming exact inbound_tier, caller_max_tier, and auth_mechanism.
#[test]
fn accept_ipc_forms_refuses_inbound_tier_exceeding_caller_principal() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let non_escalating_peer = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allows_local_presence_escalation: false,
    };
    let non_escalating_token = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
        },
        allows_local_presence_escalation: false,
    };
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            accepted_principal_forms: Some(BTreeSet::from([
                IpcControlPrincipalFormDescriptor::PackageCallerOnly,
                non_escalating_peer,
                non_escalating_token,
                IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    allows_local_presence_escalation: true,
                },
            ])),
            ..Default::default()
        });
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let bound = params.plan_params.frame_bound();
    let cases = [
        (
            "package_caller_vs_control_principal",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Inbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                    requires_idempotency_key: false,
                }),
                caller_principal_form: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                presence_nonce_form: Some(None),
                presence_receipt_form: Some(None),
            }),
            IpcCompositionRefusal::InboundTierExceedsCallerPrincipal {
                inbound_tier: IpcCallerAuthorityTier::ControlPrincipal,
                caller_max_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            },
        ),
        (
            "non_escalating_peer_creds_vs_local_presence",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                caller_principal_form: Some(non_escalating_peer),
                ..Default::default()
            }),
            IpcCompositionRefusal::InboundTierExceedsCallerPrincipal {
                inbound_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                caller_max_tier: IpcCallerAuthorityTier::ControlPrincipal,
                auth_mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
            },
        ),
        (
            "non_escalating_token_file_vs_local_presence",
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                caller_principal_form: Some(non_escalating_token),
                ..Default::default()
            }),
            IpcCompositionRefusal::InboundTierExceedsCallerPrincipal {
                inbound_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                caller_max_tier: IpcCallerAuthorityTier::ControlPrincipal,
                auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
            },
        ),
    ];

    // Act & Assert
    for (case_name, payload, expected) in cases {
        let result = accept_ipc_forms(&deps, params.clone(), payload);
        assert_eq!(result, Err(expected), "case {case_name} mismatch");
    }
} // accept_ipc_forms_refuses_inbound_tier_exceeding_caller_principal

/// Covers: XA-02, XA-09, BRANCH-INBOUND-TIER-EXCEEDS-PLAN-AUTHORITY
/// Contract: even with an authenticated peer-credential caller, an inbound frame exceeding plan_params.max_caller_authority_tier() returns InboundTierExceedsPlanCeiling.
/// Arrange: plan_params capped at AnyLocalCaller paired with an OsPeerCredentials caller presenting a ControlPrincipal inbound frame.
/// Act: invoke accept_ipc_forms against the package-scoped plan ceiling.
/// Assert: result equals Err(InboundTierExceedsPlanCeiling { inbound_tier: ControlPrincipal, plan_max_tier: AnyLocalCaller }).
#[test]
fn accept_ipc_forms_refuses_inbound_tier_exceeding_plan_authority() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let plan_params = build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        ..Default::default()
    });
    let bound = plan_params.frame_bound();
    let params = build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let payload = build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
        inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound: bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
            requires_idempotency_key: false,
        }),
        presence_nonce_form: Some(None),
        presence_receipt_form: Some(None),
        ..Default::default()
    });

    // Act
    let result = accept_ipc_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IpcCompositionRefusal::InboundTierExceedsPlanCeiling {
            inbound_tier: IpcCallerAuthorityTier::ControlPrincipal,
            plan_max_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        })
    );
} // accept_ipc_forms_refuses_inbound_tier_exceeding_plan_authority

/// Covers: XA-02, BRANCH-NO-ADMITTED-OPERATION-FOR-INBOUND-FORM
/// Contract: when zero operations in plan_params.allowed_operations() match the inbound frame's authority tier, presence requirement, and requires_idempotency_key policy, accept_ipc_forms returns NoPlanOperationMatchesInboundForm.
/// Arrange: table with a read-only ControlPrincipal plan receiving a mutating inbound frame, and a mutating-only ControlPrincipal plan receiving a read-only inbound frame.
/// Act: invoke accept_ipc_forms for each mismatched mutation-policy row.
/// Assert: each row returns Err(NoPlanOperationMatchesInboundForm) naming the inbound authority_tier and requires_idempotency_key flag.
#[test]
fn accept_ipc_forms_refuses_when_no_plan_operation_matches_inbound_form() {
    // Arrange
    let deps = build_ipc_acceptance_deps(IpcAcceptanceDepsOverrides::default());
    let read_only_plan = build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::StatusHealth])),
        ..Default::default()
    });
    let mutating_only_plan =
        build_ipc_plan_parameters(IpcPlanParametersConstructorParamsOverrides {
            max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::JobRepair])),
            ..Default::default()
        });
    let bound = read_only_plan.frame_bound();
    let cases = [
        (
            "mutating_frame_on_read_only_plan",
            build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
                plan_params: Some(read_only_plan),
                ..Default::default()
            }),
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Inbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                    requires_idempotency_key: true,
                }),
                presence_nonce_form: Some(None),
                presence_receipt_form: Some(None),
                ..Default::default()
            }),
            IpcCompositionRefusal::NoPlanOperationMatchesInboundForm {
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: true,
            },
        ),
        (
            "read_only_frame_on_mutating_only_plan",
            build_ipc_acceptance_params(IpcAcceptanceParamsOverrides {
                plan_params: Some(mutating_only_plan),
                ..Default::default()
            }),
            build_ipc_acceptance_payload(IpcAcceptancePayloadOverrides {
                inbound_frame_form: Some(IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Inbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                    requires_idempotency_key: false,
                }),
                presence_nonce_form: Some(None),
                presence_receipt_form: Some(None),
                ..Default::default()
            }),
            IpcCompositionRefusal::NoPlanOperationMatchesInboundForm {
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: false,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected) in cases {
        let result = accept_ipc_forms(&deps, params, payload);
        assert_eq!(result, Err(expected), "case {case_name} mismatch");
    }
} // accept_ipc_forms_refuses_when_no_plan_operation_matches_inbound_form
