//! Unit tests covering secret-free `std::fmt::Display` rendering and `std::error::Error::source` fidelity across every closed variant of [`super::IpcCompositionRefusal`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcIdentifier, IpcInheritedPropertyKind,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism, IpcSlotIdentifier,
    IpcSlotInheritanceRuleOverrides, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRESENCE_NONCE_BYTES,
    build_ipc_slot_inheritance_rule,
};

use super::IpcCompositionRefusal;

/// Covers: IC-05, XA-01, XA-02, XA-09, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: Display renders every closed IpcCompositionRefusal variant using secret-free canonical names and numeric bounds, while Error::source returns Some(inner) solely for Declaration.
/// Arrange: table containing every closed variant of IpcCompositionRefusal (all 23 variants) with expected canonical tokens and expected Error::source presence.
/// Act: format each refusal via Display and inspect std::error::Error::source.
/// Assert: every formatted message contains its expected canonical tokens, Declaration::source downcasts to the inner IpcDeclarationError, and every other variant's source is None.
#[test]
fn ipc_composition_refusal_display_is_secret_free_and_source_matches_declaration_only() {
    // Arrange
    let bound_a = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 4_096,
        max_outbound_frame_bytes: 8_192,
        max_inbound_queue_depth: 16,
    };
    let bound_b = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 64,
    };
    let token_principal = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        token_secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
        },
        allows_local_presence_escalation: true,
    };
    let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 45_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let receipt_form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let rule = build_ipc_slot_inheritance_rule(IpcSlotInheritanceRuleOverrides {
        output_slot: Some(IpcSlotIdentifier::OutboundFrame),
        source_slot: Some(IpcSlotIdentifier::InboundFrame),
        inherited_property: Some(IpcInheritedPropertyKind::FrameSizeBound),
    });
    let cases: [(
        &str,
        IpcCompositionRefusal,
        &[&str],
        Option<IpcDeclarationError>,
    ); 23] = [
        (
            "member_identifier_mismatch",
            IpcCompositionRefusal::MemberIdentifierMismatch {
                selected_member: IpcIdentifier::UnixSocket,
                declared_member: IpcIdentifier::NamedPipe,
            },
            &["unix_socket", "named_pipe"],
            None,
        ),
        (
            "unsupported_plan_operation",
            IpcCompositionRefusal::UnsupportedPlanOperation {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::IdentityCreate,
            },
            &["unix_socket", "identity.create"],
            None,
        ),
        (
            "unaccepted_plan_frame_bound",
            IpcCompositionRefusal::UnacceptedPlanFrameBound {
                frame_bound: bound_a,
            },
            &["length_prefixed_bounded_frame", "4096", "8192", "16"],
            None,
        ),
        (
            "declaration",
            IpcCompositionRefusal::Declaration(IpcDeclarationError::EmptyFrame),
            &["ipc frame length cannot be zero"],
            Some(IpcDeclarationError::EmptyFrame),
        ),
        (
            "inbound_slot_direction_mismatch",
            IpcCompositionRefusal::InboundSlotDirectionMismatch {
                actual_direction: IpcFrameDirection::Outbound,
            },
            &["outbound"],
            None,
        ),
        (
            "inbound_frame_bound_mismatch",
            IpcCompositionRefusal::InboundFrameBoundMismatch {
                expected_frame_bound: bound_b,
                actual_frame_bound: bound_a,
            },
            &["65536", "4096"],
            None,
        ),
        (
            "unaccepted_caller_principal_form",
            IpcCompositionRefusal::UnacceptedCallerPrincipalForm {
                principal_form: token_principal,
            },
            &[
                "control_principal_token_file",
                "verification_secret:memory_only:32B",
            ],
            None,
        ),
        (
            "inbound_tier_exceeds_caller_principal",
            IpcCompositionRefusal::InboundTierExceedsCallerPrincipal {
                inbound_tier: IpcCallerAuthorityTier::ControlPrincipal,
                caller_max_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            },
            &[
                "control_principal",
                "any_local_caller",
                "unauthenticated_local",
            ],
            None,
        ),
        (
            "inbound_tier_exceeds_plan_ceiling",
            IpcCompositionRefusal::InboundTierExceedsPlanCeiling {
                inbound_tier: IpcCallerAuthorityTier::ControlPrincipal,
                plan_max_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            },
            &["control_principal", "any_local_caller"],
            None,
        ),
        (
            "no_plan_operation_matches_inbound_form",
            IpcCompositionRefusal::NoPlanOperationMatchesInboundForm {
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: true,
            },
            &["control_principal", "true"],
            None,
        ),
        (
            "unexpected_presence_slot_for_tier",
            IpcCompositionRefusal::UnexpectedPresenceSlotForTier {
                slot: IpcSlotIdentifier::PresenceNonce,
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            },
            &["presence_nonce", "any_local_caller"],
            None,
        ),
        (
            "missing_presence_slot_for_escalation",
            IpcCompositionRefusal::MissingPresenceSlotForEscalation {
                missing_slot: IpcSlotIdentifier::PresenceReceipt,
            },
            &["presence_receipt"],
            None,
        ),
        (
            "unaccepted_presence_nonce_form",
            IpcCompositionRefusal::UnacceptedPresenceNonceForm { nonce_form },
            &[
                "daemon_issued_pending_nonce",
                "32",
                "45000",
                "daemon_desktop_dialog",
            ],
            None,
        ),
        (
            "unaccepted_presence_receipt_form",
            IpcCompositionRefusal::UnacceptedPresenceReceiptForm { receipt_form },
            &[
                "daemon_confirmed_presence_receipt",
                "platform_native_prompt",
            ],
            None,
        ),
        (
            "presence_surface_disagreement",
            IpcCompositionRefusal::PresenceSurfaceDisagreement {
                nonce_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                receipt_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
            },
            &["daemon_desktop_dialog", "platform_native_prompt"],
            None,
        ),
        (
            "unadmitted_presence_surface",
            IpcCompositionRefusal::UnadmittedPresenceSurface {
                surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
            },
            &["platform_native_prompt"],
            None,
        ),
        (
            "presence_nonce_ttl_exceeds_plan_limit",
            IpcCompositionRefusal::PresenceNonceTtlExceedsPlanLimit {
                nonce_max_ttl_millis: 60_000,
                plan_ttl_millis: 30_000,
            },
            &["60000", "30000"],
            None,
        ),
        (
            "principal_form_mismatch",
            IpcCompositionRefusal::PrincipalFormMismatch {
                slot: IpcSlotIdentifier::PresenceNonce,
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            &[
                "presence_nonce",
                PrincipalIdFormDescriptor::EvmBytes20.name(),
                PrincipalIdFormDescriptor::ProtocolBytes64.name(),
            ],
            None,
        ),
        (
            "incompatible_slot_inheritance_rule",
            IpcCompositionRefusal::IncompatibleSlotInheritanceRule { rule },
            &["outbound_frame", "inbound_frame", "frame_size_bound"],
            None,
        ),
        (
            "no_matching_outbound_frame_form",
            IpcCompositionRefusal::NoMatchingOutboundFrameForm {
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: false,
            },
            &["control_principal", "false"],
            None,
        ),
        (
            "outbound_frame_exceeds_declared_ceiling",
            IpcCompositionRefusal::OutboundFrameExceedsDeclaredCeiling {
                candidate_frame_bound: bound_b,
                ceiling_frame_bound: bound_a,
            },
            &["65536", "4096"],
            None,
        ),
        (
            "unsatisfied_slot_inheritance_rule",
            IpcCompositionRefusal::UnsatisfiedSlotInheritanceRule { rule },
            &["outbound_frame", "inbound_frame", "frame_size_bound"],
            None,
        ),
        (
            "ambiguous_outbound_frame_form",
            IpcCompositionRefusal::AmbiguousOutboundFrameForm { candidate_count: 2 },
            &["2"],
            None,
        ),
    ];

    // Act & Assert
    for (case_name, refusal, required_tokens, expected_source) in cases {
        let rendered = refusal.to_string();
        for token in required_tokens {
            assert!(
                rendered.contains(token),
                "case {case_name}: Display '{rendered}' missing expected token '{token}'"
            );
        }
        match expected_source {
            Some(expected_inner) => {
                let actual_inner = refusal
                    .source()
                    .and_then(|err| err.downcast_ref::<IpcDeclarationError>());
                assert_eq!(
                    actual_inner,
                    Some(&expected_inner),
                    "case {case_name}: Declaration source downcast mismatch"
                );
            }
            None => {
                assert!(
                    refusal.source().is_none(),
                    "case {case_name}: direct refusal source must be None"
                );
            }
        }
    }
} // ipc_composition_refusal_display_is_secret_free_and_source_matches_declaration_only
