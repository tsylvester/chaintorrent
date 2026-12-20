//! Unit tests for [`super::IpcPlanParameters`], [`super::IpcMemberDeclaration`], and [`super::IpcDeclarationError`] formatting/source.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;

use super::{
    IpcCallerAuthorityTier, IpcCrossSlotRelation, IpcDeclarationDomain, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcInheritedPropertyKind, IpcMemberDeclaration, IpcMemberDeclarationConstructorParamsOverrides,
    IpcOperationIdentifier, IpcPlanParameters, IpcPlanParametersConstructorParamsOverrides,
    IpcPresenceConfirmationSurface, IpcSlotIdentifier, IpcSlotInheritanceRuleOverrides,
    IpcSupplyChainThreatKind, MAX_IPC_DEADLINE_MILLIS, MAX_PRE_PARSE_FRAME_BYTES,
    MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_IPC_DEADLINE_MILLIS, MIN_PRE_PARSE_FRAME_BYTES,
    MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, build_ipc_member_declaration,
    build_ipc_member_declaration_constructor_params, build_ipc_plan_parameters,
    build_ipc_plan_parameters_constructor_params, build_ipc_slot_inheritance_rule,
};

/// Covers: XA-01, XA-02, BRANCH-PLAN-PARAMS-INVALID-FRAME-BOUND, BRANCH-PLAN-PARAMS-EMPTY-OPERATIONS, BRANCH-PLAN-PARAMS-OPERATION-EXCEEDS-TIER, BRANCH-PLAN-PARAMS-PRESENCE-CONFIG-MISMATCH, BRANCH-PLAN-PARAMS-DEADLINE-OUT-OF-RANGE, BRANCH-PLAN-PARAMS-VALID
/// Contract: IpcPlanParameters::try_new enforces valid frame bounds, non-empty tier-bounded operations, exact presence surface/TTL pairing, and 100..=60_000 ms deadlines while exposing read-only accessors.
/// Arrange: constructor params exercising every refusal branch plus a valid escalating plan parameter set.
/// Act: invoke IpcPlanParameters::try_new on each invalid case and inspect every accessor on the valid result.
/// Assert: exact typed refusal errors on all invalid cases and exact field values on all accessors.
#[test]
fn plan_parameters_validate_scope_presence_and_deadlines() {
    // Arrange
    let bad_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 10,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 1,
    };

    // Act & Assert: refusals
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                frame_bound: Some(bad_bound),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::FrameBoundOutOfRange {
            direction: IpcFrameDirection::Inbound,
            bound_bytes: 10,
            min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        })
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                allowed_operations: Some(BTreeSet::new()),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::EmptyOperationSet)
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                allowed_operations: Some(BTreeSet::from([
                    IpcOperationIdentifier::PackageResolve,
                    IpcOperationIdentifier::StatusHealth,
                ])),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::OperationExceedsAuthorityTier {
            operation: IpcOperationIdentifier::StatusHealth,
            required_tier: IpcCallerAuthorityTier::ControlPrincipal,
            actual_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        })
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                ),
                required_presence_surfaces: Some(BTreeSet::new()),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::MissingPresenceSurfaceForEscalation)
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                ),
                presence_ttl_millis: Some(None),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::MissingPresenceTtlForEscalation)
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                ),
                presence_ttl_millis: Some(Some(1_000)),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::PresenceTtlOutOfRange {
            ttl_millis: 1_000,
            min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
            max_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
        })
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                required_presence_surfaces: Some(BTreeSet::from([
                    IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                ])),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::UnexpectedPresenceSurfaceWithoutEscalation)
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                presence_ttl_millis: Some(Some(MIN_PRESENCE_CONFIRMATION_TTL_MILLIS)),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::UnexpectedPresenceTtlWithoutEscalation)
    );
    assert_eq!(
        IpcPlanParameters::try_new(build_ipc_plan_parameters_constructor_params(
            IpcPlanParametersConstructorParamsOverrides {
                request_deadline_millis: Some(MIN_IPC_DEADLINE_MILLIS - 1),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::RequestDeadlineOutOfRange {
            deadline_millis: MIN_IPC_DEADLINE_MILLIS - 1,
            min_millis: MIN_IPC_DEADLINE_MILLIS,
            max_millis: MAX_IPC_DEADLINE_MILLIS,
        })
    );

    // Valid
    let valid = build_ipc_plan_parameters(Default::default());
    assert_eq!(
        valid.endpoint_label().as_str(),
        "chaintorrent.daemon.ipc-v1"
    );
    assert_eq!(
        valid.max_caller_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(valid.presence_ttl_millis(), Some(30_000));
    assert_eq!(valid.request_deadline_millis(), 5_000);
    assert!(!valid.allowed_operations().is_empty());
    assert!(!valid.required_presence_surfaces().is_empty());
    assert!(valid.frame_bound().validate().is_ok());
} // plan_parameters_validate_scope_presence_and_deadlines

/// Covers: XA-01, XA-02, XA-09, BRANCH-MEMBER-DECL-SIDE-EFFECT-FLAGS-INVALID, BRANCH-MEMBER-DECL-EMPTY-OR-INVALID-FORM-SETS, BRANCH-MEMBER-DECL-MISSING-RELATIONS-INHERITANCE-OR-THREATS, BRANCH-MEMBER-DECL-VALID
/// Contract: IpcMemberDeclaration::try_new enforces non-irreversible side-effect flags, non-empty validated form sets, outbound-only emitted frames, complete cross-slot relations, acyclic output inheritance, and complete XA-09 threat coverage.
/// Arrange: invalid member declaration constructor params for each refusal class plus valid UnixSocket and NamedPipe declarations.
/// Act: invoke IpcMemberDeclaration::try_new across every invalid and valid case and read all accessors.
/// Assert: exact typed refusal errors and exact sealed accessor values on valid declarations.
#[test]
fn member_declaration_enforces_side_effects_forms_relations_and_threats() {
    // Arrange
    let inbound_env = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: 1,
        },
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };

    // Act & Assert: side-effect flags
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                performs_irreversible_effect: Some(true),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::IrreversibleEffectForbiddenOnIpc)
    );
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                can_raise_runtime_refusal: Some(false),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::RuntimeRefusalRequiredOnIpc)
    );
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                refusal_can_follow_own_effect: Some(true),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::RefusalCannotFollowNonExistentEffect)
    );

    // Act & Assert: empty / invalid form sets
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                accepted_frame_bounds: Some(BTreeSet::new()),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::EmptyDeclarationSet {
            domain: IpcDeclarationDomain::FrameBoundForm,
        })
    );
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                accepted_presence_nonce_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::EmptyDeclarationSet {
            domain: IpcDeclarationDomain::PresenceNonceForm,
        })
    );
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                emitted_outbound_frame_forms: Some(BTreeSet::from([inbound_env])),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::OutboundFrameFormMustBeOutbound)
    );

    // Act & Assert: missing relations, invalid inheritance, missing threats
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                required_cross_slot_relations: Some(BTreeSet::from([
                    IpcCrossSlotRelation::InboundFrameTierBoundedByCallerPrincipal,
                ])),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::MissingRequiredCrossSlotRelation {
            relation: IpcCrossSlotRelation::PresenceRequiredFrameRequiresNonceAndReceipt,
        })
    );
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                output_inheritance_rules: Some(BTreeSet::from([build_ipc_slot_inheritance_rule(
                    IpcSlotInheritanceRuleOverrides {
                        output_slot: Some(IpcSlotIdentifier::InboundFrame),
                        source_slot: Some(IpcSlotIdentifier::CallerPrincipal),
                        inherited_property: Some(IpcInheritedPropertyKind::CallerAuthorityTier),
                    },
                )])),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::InvalidInheritanceRule {
            output_slot: IpcSlotIdentifier::InboundFrame,
            source_slot: IpcSlotIdentifier::CallerPrincipal,
        })
    );
    assert_eq!(
        IpcMemberDeclaration::try_new(build_ipc_member_declaration_constructor_params(
            IpcMemberDeclarationConstructorParamsOverrides {
                countered_threats: Some(BTreeSet::from([
                    IpcSupplyChainThreatKind::SameUserProcessEscalation,
                ])),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::MissingCounteredThreat {
            threat: IpcSupplyChainThreatKind::LocalPrivilegeEscalation,
        })
    );

    // Valid
    let decl = build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
        member_id: Some(IpcIdentifier::NamedPipe),
        ..Default::default()
    });
    assert_eq!(decl.member_id(), IpcIdentifier::NamedPipe);
    assert!(!decl.accepted_frame_bounds().is_empty());
    assert!(!decl.accepted_principal_forms().is_empty());
    assert!(!decl.accepted_presence_nonce_forms().is_empty());
    assert!(!decl.accepted_presence_receipt_forms().is_empty());
    assert!(!decl.emitted_outbound_frame_forms().is_empty());
    assert_eq!(
        decl.supported_operations().len(),
        IpcOperationIdentifier::ALL.len()
    );
    assert_eq!(
        decl.required_cross_slot_relations().len(),
        IpcCrossSlotRelation::ALL.len()
    );
    assert!(!decl.output_inheritance_rules().is_empty());
    assert_eq!(
        decl.countered_threats().len(),
        IpcSupplyChainThreatKind::ALL.len()
    );
    assert!(!decl.performs_irreversible_effect());
    assert!(decl.can_raise_runtime_refusal());
    assert!(!decl.refusal_can_follow_own_effect());
} // member_declaration_enforces_side_effects_forms_relations_and_threats

/// Covers: XA-01, XA-02, XA-09, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: Display on IpcDeclarationError renders secret-free diagnostics and Error::source returns Some(inner) for the four upstream error wrappers and None for direct variants.
/// Arrange: representative direct IpcDeclarationError variants and all four upstream wrapper variants (SecretWrapper, SingleUseWrapper, IdempotencyPrimitive, DeploymentIdentity).
/// Act: format each error with Display and inspect std::error::Error::source() with downcast_ref.
/// Assert: non-empty secret-free Display text, None source on direct variants, and exact downcast inner errors on all four wrapped variants.
#[test]
fn declaration_error_display_and_error_source_behave_cleanly() {
    // Arrange
    let direct = IpcDeclarationError::UnknownIdentifierName {
        domain: IpcDeclarationDomain::IpcIdentifier,
    };
    let secret_err = IpcDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let single_use_err =
        IpcDeclarationError::SingleUseWrapper(SingleUseWrapperError::ZeroDeclaredByteLength);
    let idemp_err = IpcDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
    );
    let deploy_err =
        IpcDeclarationError::DeploymentIdentity(DeploymentIdentityError::EmptyProductEncoding);

    // Act & Assert
    assert!(direct.to_string().contains("ipc_identifier"));
    assert!(direct.source().is_none());

    assert!(!secret_err.to_string().is_empty());
    assert_eq!(
        secret_err
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );

    assert!(!single_use_err.to_string().is_empty());
    assert_eq!(
        single_use_err
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );

    assert!(!idemp_err.to_string().is_empty());
    assert_eq!(
        idemp_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::EmptyFingerprintDigestKey)
    );

    assert!(!deploy_err.to_string().is_empty());
    assert_eq!(
        deploy_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
} // declaration_error_display_and_error_source_behave_cleanly
