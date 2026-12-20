//! Exhaustive unit tests for `XA-04` `failed_capability`, safe `recovery_action`, and `XA-09` `countered_threat` classifications across every refusal detail, declaration error variant, and opaque member source in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor, SingleUseScope,
    SingleUseWrapperError,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcCrossSlotRelation, IpcDeclarationDomain, IpcDeclarationError,
    IpcFrameDirection, IpcIdentifier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, IpcSlotIdentifier, IpcSupplyChainThreatKind,
};

use super::{
    IpcFailedCapability, IpcLiveRefusalDetail, IpcRecoveryAction, IpcRefusalDetail,
    PostCustodyMemberSourceErrorParamsOverrides, PreEffectMemberSourceErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    build_post_custody_member_source_ipc_error, build_pre_effect_member_source_ipc_error,
    build_pre_effect_refusal_ipc_error, build_replayed_failure_ipc_error,
};

fn assert_live_classification(
    live: IpcLiveRefusalDetail,
    expected_cap: IpcFailedCapability,
    expected_rec: IpcRecoveryAction,
    expected_threat: Option<IpcSupplyChainThreatKind>,
) {
    let widened = live.clone().into_refusal_detail();
    let error = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        refusal_detail: Some(live.clone()),
        ..Default::default()
    });
    assert_eq!(live.failed_capability(), expected_cap);
    assert_eq!(live.recovery_action(), expected_rec);
    assert_eq!(live.countered_threat(), expected_threat);
    assert_eq!(widened.failed_capability(), expected_cap);
    assert_eq!(widened.recovery_action(), expected_rec);
    assert_eq!(widened.countered_threat(), expected_threat);
    assert_eq!(error.failed_capability(), expected_cap);
    assert_eq!(error.recovery_action(), expected_rec);
    assert_eq!(error.countered_threat(), expected_threat);
}

/// Covers: XA-01, XA-04, XA-09, BRANCH-CLASSIFY-FRAME-BOUNDARY
/// Contract: ReceiptFormRefusal, PreParseFrameBoundExceeded, InboundQueueSaturated, and all 36 frame-boundary IpcDeclarationError variants classify as FrameBoundaryValidation, SendValidBoundedIpcFrame, and Some(UntrustedFrameAbuse).
/// Arrange: direct frame-boundary refusal variants and all 36 frame-boundary IpcDeclarationError variants.
/// Act: evaluate failed_capability, recovery_action, and countered_threat across IpcLiveRefusalDetail, IpcRefusalDetail, and IpcError.
/// Assert: every case returns (FrameBoundaryValidation, SendValidBoundedIpcFrame, Some(UntrustedFrameAbuse)).
#[test]
fn classify_frame_boundary_refusals_and_declaration_errors() {
    // Arrange
    let mut cases = vec![
        IpcLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: IpcSlotIdentifier::OutboundFrame,
        },
        IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Outbound,
            actual_bytes: 2_048,
            max_bound_bytes: 1_024,
        },
        IpcLiveRefusalDetail::InboundQueueSaturated {
            max_queue_depth: 32,
        },
    ];
    let decl_variants = [
        IpcDeclarationError::UnknownIdentifierName {
            domain: IpcDeclarationDomain::Domain,
        },
        IpcDeclarationError::UnknownWireCode {
            domain: IpcDeclarationDomain::IpcIdentifier,
            wire_code: 0,
        },
        IpcDeclarationError::EmptyEncodedBytes,
        IpcDeclarationError::UnsupportedEncodingVersion { version_tag: 9 },
        IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: 8,
            actual_bytes: 2,
        },
        IpcDeclarationError::TrailingBytes {
            expected_bytes: 8,
            actual_bytes: 10,
        },
        IpcDeclarationError::InvalidBooleanFlag { flag_byte: 2 },
        IpcDeclarationError::EmptyFrame,
        IpcDeclarationError::FrameBoundOutOfRange {
            direction: IpcFrameDirection::Inbound,
            bound_bytes: 16,
            min_bytes: 256,
            max_bytes: 1_048_576,
        },
        IpcDeclarationError::InboundQueueDepthOutOfRange {
            depth: 0,
            min_depth: 1,
            max_depth: 1_024,
        },
        IpcDeclarationError::FrameSizeExceedsPreParseBound {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 1_000,
            max_bound_bytes: 512,
        },
        IpcDeclarationError::PayloadBodyExceedsCeiling {
            actual_bytes: 2_000_000,
            max_bytes: 1_048_430,
        },
        IpcDeclarationError::EmptyEndpointLabel,
        IpcDeclarationError::EndpointLabelExceedsMaximum {
            actual_bytes: 200,
            max_bytes: 128,
        },
        IpcDeclarationError::InvalidEndpointLabelByte { byte_index: 3 },
        IpcDeclarationError::EndpointLabelTraversalRefused,
        IpcDeclarationError::RequestDeadlineOutOfRange {
            deadline_millis: 10,
            min_millis: 100,
            max_millis: 60_000,
        },
        IpcDeclarationError::ReceiptFormMismatch {
            domain: IpcDeclarationDomain::FrameEnvelopeForm,
        },
        IpcDeclarationError::FrameDirectionMismatch {
            expected: IpcFrameDirection::Inbound,
            actual: IpcFrameDirection::Outbound,
        },
        IpcDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        IpcDeclarationError::ArithmeticOverflow,
        IpcDeclarationError::EmptyOperationSet,
        IpcDeclarationError::MissingPresenceSurfaceForEscalation,
        IpcDeclarationError::UnexpectedPresenceSurfaceWithoutEscalation,
        IpcDeclarationError::MissingPresenceTtlForEscalation,
        IpcDeclarationError::UnexpectedPresenceTtlWithoutEscalation,
        IpcDeclarationError::EmptyDeclarationSet {
            domain: IpcDeclarationDomain::FrameBoundForm,
        },
        IpcDeclarationError::OutboundFrameFormMustBeOutbound,
        IpcDeclarationError::MissingRequiredCrossSlotRelation {
            relation: IpcCrossSlotRelation::OutboundFrameBoundedByDeclaredCeiling,
        },
        IpcDeclarationError::InvalidInheritanceRule {
            output_slot: IpcSlotIdentifier::InboundFrame,
            source_slot: IpcSlotIdentifier::InboundFrame,
        },
        IpcDeclarationError::MissingCounteredThreat {
            threat: IpcSupplyChainThreatKind::UntrustedFrameAbuse,
        },
        IpcDeclarationError::IrreversibleEffectForbiddenOnIpc,
        IpcDeclarationError::RuntimeRefusalRequiredOnIpc,
        IpcDeclarationError::RefusalCannotFollowNonExistentEffect,
        IpcDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        IpcDeclarationError::DeploymentIdentity(DeploymentIdentityError::EmptyProductEncoding),
    ];
    for decl in decl_variants {
        cases.push(IpcLiveRefusalDetail::BoundaryDeclaration(decl));
    }

    // Act & Assert
    for case in cases {
        assert_live_classification(
            case,
            IpcFailedCapability::FrameBoundaryValidation,
            IpcRecoveryAction::SendValidBoundedIpcFrame,
            Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
        );
    }
} // classify_frame_boundary_refusals_and_declaration_errors

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-CLASSIFY-MEMBER-SELECTION, BRANCH-CLASSIFY-PRINCIPAL-AUTH
/// Contract: UnselectedIdentifier classifies under AdapterMemberSelection with None threat, while principal-auth refusals and all 10 principal-auth declaration errors classify under ControlPrincipalAuthentication countering LocalPrivilegeEscalation.
/// Arrange: UnselectedIdentifier plus direct principal-auth refusal variants and all 10 principal-auth IpcDeclarationError variants.
/// Act: evaluate failed_capability, recovery_action, and countered_threat across live, widened, and IpcError views.
/// Assert: member selection yields (AdapterMemberSelection, SelectConfiguredPlatformIpcAdapter, None) and all principal-auth cases yield (ControlPrincipalAuthentication, AuthenticateAsInstallingControlPrincipal, Some(LocalPrivilegeEscalation)).
#[test]
fn classify_member_selection_and_principal_authentication() {
    // Arrange
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides::default()),
        )),
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });
    let member_selection = IpcLiveRefusalDetail::UnselectedIdentifier {
        identifier: IpcIdentifier::UnixSocket,
    };
    let token_32 = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let token_64 = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 64,
    };
    let principal_auth_cases = [
        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
            mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        },
        IpcLiveRefusalDetail::ControlTokenFormMismatch {
            expected_form: token_32,
            actual_form: token_64,
        },
        IpcLiveRefusalDetail::PrincipalIdentityMismatch {
            expected_principal: evm_principal,
            actual_principal: pq_principal,
        },
        IpcLiveRefusalDetail::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::ControlTokenMaterialKindInvalid {
                actual_kind: SecretMaterialKind::HolderSeed,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::ControlTokenLengthOutOfRange {
                declared_bytes: 16,
                min_bytes: 32,
                max_bytes: 64,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::AuthMechanismMismatch {
            expected: IpcPrincipalAuthMechanism::OsPeerCredentials,
            actual: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
        }),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::AuthMechanismRefusesAuthorityTier {
                mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
                tier: IpcCallerAuthorityTier::ControlPrincipal,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::UnexpectedPrincipalForPackageCaller,
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::MissingPrincipalForControlCaller,
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::PrincipalFormMismatch {
            expected: PrincipalIdFormDescriptor::EvmBytes20,
            actual: PrincipalIdFormDescriptor::ProtocolBytes64,
        }),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::UnexpectedAuthTokenForMechanism {
                mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::MissingAuthTokenForTokenFile,
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::AuthTokenFormMismatch {
            expected: token_32,
            actual: token_64,
        }),
    ];

    // Act & Assert
    assert_live_classification(
        member_selection,
        IpcFailedCapability::AdapterMemberSelection,
        IpcRecoveryAction::SelectConfiguredPlatformIpcAdapter,
        None,
    );
    for case in principal_auth_cases {
        assert_live_classification(
            case,
            IpcFailedCapability::ControlPrincipalAuthentication,
            IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal,
            Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
        );
    }
} // classify_member_selection_and_principal_authentication

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-CLASSIFY-CALLER-ISOLATION-LOCAL-PRIVILEGE, BRANCH-CLASSIFY-CALLER-ISOLATION-SAME-USER, BRANCH-CLASSIFY-CALLER-ISOLATION-UNTRUSTED-FRAME
/// Contract: caller-authority isolation partitions LocalPrivilegeEscalation, SameUserProcessEscalation, and UntrustedFrameAbuse according to operation required tier and caller actual/maximum tier.
/// Arrange: cases across OperationNotPermitted, InsufficientCallerAuthority, AuthorityTierExceedsFormMaximum, and OperationExceedsAuthorityTier for each caller tier.
/// Act: evaluate failed_capability, recovery_action, and countered_threat across live, widened, and IpcError views.
/// Assert: every case returns CallerAuthorityIsolation and InvokePermittedOperationForCallerTier with its exact XA-09 threat attribution.
#[test]
fn classify_caller_authority_isolation_variants() {
    // Arrange
    let local_privilege_cases = [
        IpcLiveRefusalDetail::OperationNotPermitted {
            operation: IpcOperationIdentifier::StatusHealth,
        },
        IpcLiveRefusalDetail::InsufficientCallerAuthority {
            operation: IpcOperationIdentifier::StatusHealth,
            required_tier: IpcCallerAuthorityTier::ControlPrincipal,
            actual_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        },
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::AuthorityTierExceedsFormMaximum {
                requested_tier: IpcCallerAuthorityTier::ControlPrincipal,
                max_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::OperationExceedsAuthorityTier {
                operation: IpcOperationIdentifier::StatusHealth,
                required_tier: IpcCallerAuthorityTier::ControlPrincipal,
                actual_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            },
        ),
    ];
    let same_user_cases = [
        IpcLiveRefusalDetail::OperationNotPermitted {
            operation: IpcOperationIdentifier::IdentityCreate,
        },
        IpcLiveRefusalDetail::InsufficientCallerAuthority {
            operation: IpcOperationIdentifier::IdentityCreate,
            required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            actual_tier: IpcCallerAuthorityTier::ControlPrincipal,
        },
        IpcLiveRefusalDetail::InsufficientCallerAuthority {
            operation: IpcOperationIdentifier::AdminUninstall,
            required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            actual_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        },
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::AuthorityTierExceedsFormMaximum {
                requested_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                max_tier: IpcCallerAuthorityTier::ControlPrincipal,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::OperationExceedsAuthorityTier {
                operation: IpcOperationIdentifier::IdentityCreate,
                required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                actual_tier: IpcCallerAuthorityTier::ControlPrincipal,
            },
        ),
    ];
    let untrusted_frame_cases = [
        IpcLiveRefusalDetail::OperationNotPermitted {
            operation: IpcOperationIdentifier::PackageResolve,
        },
        IpcLiveRefusalDetail::OperationNotPermitted {
            operation: IpcOperationIdentifier::PackageStatus,
        },
    ];

    // Act & Assert
    for case in local_privilege_cases {
        assert_live_classification(
            case,
            IpcFailedCapability::CallerAuthorityIsolation,
            IpcRecoveryAction::InvokePermittedOperationForCallerTier,
            Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
        );
    }
    for case in same_user_cases {
        assert_live_classification(
            case,
            IpcFailedCapability::CallerAuthorityIsolation,
            IpcRecoveryAction::InvokePermittedOperationForCallerTier,
            Some(IpcSupplyChainThreatKind::SameUserProcessEscalation),
        );
    }
    for case in untrusted_frame_cases {
        assert_live_classification(
            case,
            IpcFailedCapability::CallerAuthorityIsolation,
            IpcRecoveryAction::InvokePermittedOperationForCallerTier,
            Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
        );
    }
} // classify_caller_authority_isolation_variants

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-CLASSIFY-PRESENCE-SAME-USER, BRANCH-CLASSIFY-PRESENCE-REPLAY-OR-FORGERY
/// Contract: missing or rejected presence confirmations counter SameUserProcessEscalation, while stale, malformed, mismatched, or untraced presence artifacts and all 12 presence declaration errors counter PresenceReplayOrForgery.
/// Arrange: PresenceConfirmationRequired, PresenceConfirmationRejected, direct presence replay/forgery variants, and all 12 presence IpcDeclarationError variants.
/// Act: evaluate failed_capability, recovery_action, and countered_threat across live, widened, and IpcError views.
/// Assert: every case returns InteractivePresenceConfirmation and ConfirmOnDaemonOwnedPresenceSurface with exact threat attribution.
#[test]
fn classify_interactive_presence_confirmation_variants() {
    // Arrange
    let same_user_cases = [
        IpcLiveRefusalDetail::PresenceConfirmationRequired {
            operation: IpcOperationIdentifier::IdentityCreate,
        },
        IpcLiveRefusalDetail::PresenceConfirmationRejected {
            operation: IpcOperationIdentifier::AdminUninstall,
            surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
        },
    ];
    let replay_or_forgery_cases = [
        IpcLiveRefusalDetail::PresenceNonceFormMismatch {
            expected_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 120,
            },
            actual_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 152,
            },
        },
        IpcLiveRefusalDetail::PresenceConfirmationExpired {
            operation: IpcOperationIdentifier::IdentityCreate,
            expires_at_unix_millis: 100,
            observed_at_unix_millis: 200,
        },
        IpcLiveRefusalDetail::PresenceBindingMismatch {
            operation: IpcOperationIdentifier::DeviceRevoke,
        },
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::PresenceNonceLengthOutOfRange {
                declared_bytes: 8,
                min_bytes: 32,
                max_bytes: 64,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::PresenceTtlOutOfRange {
            ttl_millis: 1,
            min_millis: 5_000,
            max_millis: 300_000,
        }),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                operation: IpcOperationIdentifier::StatusHealth,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::PresenceSurfaceMismatch {
            expected: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
            actual: IpcPresenceConfirmationSurface::PlatformNativePrompt,
        }),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroPresenceNonce),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroNonceDigest),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::PresenceExpiryNotAfterIssue {
                issued_at_unix_millis: 200,
                expires_at_unix_millis: 200,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::PresenceLifetimeExceedsFormTtl {
                actual_ttl_millis: 400_000,
                max_ttl_millis: 300_000,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ConsentTraceNotRecorded),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::PresenceNonceCommitModeRefused {
                mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        )),
    ];

    // Act & Assert
    for case in same_user_cases {
        assert_live_classification(
            case,
            IpcFailedCapability::InteractivePresenceConfirmation,
            IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
            Some(IpcSupplyChainThreatKind::SameUserProcessEscalation),
        );
    }
    for case in replay_or_forgery_cases {
        assert_live_classification(
            case,
            IpcFailedCapability::InteractivePresenceConfirmation,
            IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
            Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery),
        );
    }
} // classify_interactive_presence_confirmation_variants

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-CLASSIFY-IDEMPOTENCY-UNTRUSTED-FRAME, BRANCH-CLASSIFY-IDEMPOTENCY-REPLAY-OR-LEASE, BRANCH-CLASSIFY-CLAIM-ONCE-REPLAY, BRANCH-CLASSIFY-ADAPTER-EXECUTION
/// Contract: idempotency, claim-once replay, deadline exceeded, and opaque member source failures map deterministically to their XA-04 capability, safe recovery action, and XA-09 threat attribution.
/// Arrange: KeyPayloadMismatch with all 7 idempotency declaration errors, LiveLeaseConflict, ReplayedFailure, AlreadyClaimedSingleUseOutput, DeadlineExceeded, and pre-effect/post-custody MemberSource errors.
/// Act: evaluate failed_capability, recovery_action, and countered_threat across every constructed refusal and IpcError.
/// Assert: each group matches its exact capability, recovery action, and Some/None threat attribution.
#[test]
fn classify_idempotency_claim_once_and_adapter_execution() {
    // Arrange
    let idempotency_untrusted_cases = [
        IpcLiveRefusalDetail::KeyPayloadMismatch,
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroCorrelationId),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::IdempotencyKeyNotPermittedForAnyLocalCaller,
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::IdempotencyKeyPolicyMismatch {
                operation: IpcOperationIdentifier::JobRepair,
                form_requires_key: false,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation {
                operation: IpcOperationIdentifier::JobRepair,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::UnexpectedIdempotencyKeyForReadOnlyOperation {
                operation: IpcOperationIdentifier::StatusHealth,
            },
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::IdempotencyKeyCorrelationMismatch,
        ),
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroCorrelationId,
        )),
    ];
    let replayed_detail = IpcRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ),
    };
    let replayed_error =
        build_replayed_failure_ipc_error(ReplayedFailureErrorParamsOverrides::default());
    let pre_member_error = build_pre_effect_member_source_ipc_error(
        PreEffectMemberSourceErrorParamsOverrides::default(),
    );
    let post_member_error = build_post_custody_member_source_ipc_error(
        PostCustodyMemberSourceErrorParamsOverrides::default(),
    );

    // Act & Assert
    for case in idempotency_untrusted_cases {
        assert_live_classification(
            case,
            IpcFailedCapability::IdempotencyAndSingleUseCustody,
            IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
            Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
        );
    }
    assert_live_classification(
        IpcLiveRefusalDetail::LiveLeaseConflict,
        IpcFailedCapability::IdempotencyAndSingleUseCustody,
        IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
        None,
    );
    assert_eq!(
        replayed_detail.failed_capability(),
        IpcFailedCapability::IdempotencyAndSingleUseCustody
    );
    assert_eq!(
        replayed_detail.recovery_action(),
        IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey
    );
    assert_eq!(replayed_detail.countered_threat(), None);
    assert_eq!(
        replayed_error.failed_capability(),
        IpcFailedCapability::IdempotencyAndSingleUseCustody
    );
    assert_eq!(
        replayed_error.recovery_action(),
        IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey
    );
    assert_eq!(replayed_error.countered_threat(), None);

    assert_live_classification(
        IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
        IpcFailedCapability::IdempotencyAndSingleUseCustody,
        IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
        Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery),
    );
    assert_live_classification(
        IpcLiveRefusalDetail::DeadlineExceeded {
            deadline_millis: 2_500,
        },
        IpcFailedCapability::LocalIpcAdapterExecution,
        IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
        None,
    );
    for member_error in [&pre_member_error, &post_member_error] {
        assert_eq!(
            member_error.failed_capability(),
            IpcFailedCapability::LocalIpcAdapterExecution
        );
        assert_eq!(
            member_error.recovery_action(),
            IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry
        );
        assert_eq!(member_error.countered_threat(), None);
    }
} // classify_idempotency_claim_once_and_adapter_execution
