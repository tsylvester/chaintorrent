//! Exhaustive refusal-detail widening, narrowing, `XA-04` capability/recovery classification, and `XA-09` supply-chain threat attribution for [`super`].

use crate::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcOperationIdentifier, IpcSupplyChainThreatKind,
};

use super::interface::{
    IpcFailedCapability, IpcLiveRefusalDetail, IpcRecoveryAction, IpcRefusalDetail,
    IpcRefusalDetailNarrowing,
};

#[derive(Clone, Copy)]
pub(super) struct IpcClassification {
    pub(super) failed_capability: IpcFailedCapability,
    pub(super) recovery_action: IpcRecoveryAction,
    pub(super) countered_threat: Option<IpcSupplyChainThreatKind>,
}

const FRAME_BOUNDARY_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::FrameBoundaryValidation,
    recovery_action: IpcRecoveryAction::SendValidBoundedIpcFrame,
    countered_threat: Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
};

const MEMBER_SELECTION_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::AdapterMemberSelection,
    recovery_action: IpcRecoveryAction::SelectConfiguredPlatformIpcAdapter,
    countered_threat: None,
};

const PRINCIPAL_AUTH_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::ControlPrincipalAuthentication,
    recovery_action: IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal,
    countered_threat: Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
};

const CALLER_ISOLATION_LOCAL_PRIVILEGE_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::CallerAuthorityIsolation,
    recovery_action: IpcRecoveryAction::InvokePermittedOperationForCallerTier,
    countered_threat: Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
};

const CALLER_ISOLATION_SAME_USER_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::CallerAuthorityIsolation,
    recovery_action: IpcRecoveryAction::InvokePermittedOperationForCallerTier,
    countered_threat: Some(IpcSupplyChainThreatKind::SameUserProcessEscalation),
};

const CALLER_ISOLATION_UNTRUSTED_FRAME_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::CallerAuthorityIsolation,
    recovery_action: IpcRecoveryAction::InvokePermittedOperationForCallerTier,
    countered_threat: Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
};

const PRESENCE_SAME_USER_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::InteractivePresenceConfirmation,
    recovery_action: IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
    countered_threat: Some(IpcSupplyChainThreatKind::SameUserProcessEscalation),
};

const PRESENCE_REPLAY_OR_FORGERY_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::InteractivePresenceConfirmation,
    recovery_action: IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
    countered_threat: Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery),
};

const IDEMPOTENCY_UNTRUSTED_FRAME_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::IdempotencyAndSingleUseCustody,
    recovery_action: IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
    countered_threat: Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
};

const IDEMPOTENCY_REPLAY_OR_LEASE_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::IdempotencyAndSingleUseCustody,
    recovery_action: IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
    countered_threat: None,
};

const CLAIM_ONCE_REPLAY_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::IdempotencyAndSingleUseCustody,
    recovery_action: IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
    countered_threat: Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery),
};

pub(super) const ADAPTER_EXECUTION_CLASS: IpcClassification = IpcClassification {
    failed_capability: IpcFailedCapability::LocalIpcAdapterExecution,
    recovery_action: IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
    countered_threat: None,
};

const fn classify_operation_not_permitted(operation: IpcOperationIdentifier) -> IpcClassification {
    if operation.requires_local_presence() {
        return CALLER_ISOLATION_SAME_USER_CLASS;
    }
    match operation.required_authority_tier() {
        IpcCallerAuthorityTier::AnyLocalCaller => CALLER_ISOLATION_UNTRUSTED_FRAME_CLASS,
        IpcCallerAuthorityTier::ControlPrincipal => CALLER_ISOLATION_LOCAL_PRIVILEGE_CLASS,
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            CALLER_ISOLATION_SAME_USER_CLASS
        }
    }
}

const fn classify_caller_tier_escalation(tier: IpcCallerAuthorityTier) -> IpcClassification {
    match tier {
        IpcCallerAuthorityTier::AnyLocalCaller => CALLER_ISOLATION_LOCAL_PRIVILEGE_CLASS,
        IpcCallerAuthorityTier::ControlPrincipal
        | IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            CALLER_ISOLATION_SAME_USER_CLASS
        }
    }
}

const fn classify_declaration_error(error: &IpcDeclarationError) -> IpcClassification {
    match error {
        IpcDeclarationError::UnknownIdentifierName { .. }
        | IpcDeclarationError::UnknownWireCode { .. }
        | IpcDeclarationError::EmptyEncodedBytes
        | IpcDeclarationError::UnsupportedEncodingVersion { .. }
        | IpcDeclarationError::TruncatedEncoding { .. }
        | IpcDeclarationError::TrailingBytes { .. }
        | IpcDeclarationError::InvalidBooleanFlag { .. }
        | IpcDeclarationError::EmptyFrame
        | IpcDeclarationError::FrameBoundOutOfRange { .. }
        | IpcDeclarationError::InboundQueueDepthOutOfRange { .. }
        | IpcDeclarationError::FrameSizeExceedsPreParseBound { .. }
        | IpcDeclarationError::PayloadBodyExceedsCeiling { .. }
        | IpcDeclarationError::EmptyEndpointLabel
        | IpcDeclarationError::EndpointLabelExceedsMaximum { .. }
        | IpcDeclarationError::InvalidEndpointLabelByte { .. }
        | IpcDeclarationError::EndpointLabelTraversalRefused
        | IpcDeclarationError::RequestDeadlineOutOfRange { .. }
        | IpcDeclarationError::ReceiptFormMismatch { .. }
        | IpcDeclarationError::FrameDirectionMismatch { .. }
        | IpcDeclarationError::DigestContextExceedsMaximum { .. }
        | IpcDeclarationError::ArithmeticOverflow
        | IpcDeclarationError::EmptyOperationSet
        | IpcDeclarationError::MissingPresenceSurfaceForEscalation
        | IpcDeclarationError::UnexpectedPresenceSurfaceWithoutEscalation
        | IpcDeclarationError::MissingPresenceTtlForEscalation
        | IpcDeclarationError::UnexpectedPresenceTtlWithoutEscalation
        | IpcDeclarationError::EmptyDeclarationSet { .. }
        | IpcDeclarationError::OutboundFrameFormMustBeOutbound
        | IpcDeclarationError::MissingRequiredCrossSlotRelation { .. }
        | IpcDeclarationError::InvalidInheritanceRule { .. }
        | IpcDeclarationError::MissingCounteredThreat { .. }
        | IpcDeclarationError::IrreversibleEffectForbiddenOnIpc
        | IpcDeclarationError::RuntimeRefusalRequiredOnIpc
        | IpcDeclarationError::RefusalCannotFollowNonExistentEffect
        | IpcDeclarationError::SecretWrapper(_)
        | IpcDeclarationError::DeploymentIdentity(_) => FRAME_BOUNDARY_CLASS,

        IpcDeclarationError::ControlTokenMaterialKindInvalid { .. }
        | IpcDeclarationError::ControlTokenLengthOutOfRange { .. }
        | IpcDeclarationError::AuthMechanismMismatch { .. }
        | IpcDeclarationError::AuthMechanismRefusesAuthorityTier { .. }
        | IpcDeclarationError::UnexpectedPrincipalForPackageCaller
        | IpcDeclarationError::MissingPrincipalForControlCaller
        | IpcDeclarationError::PrincipalFormMismatch { .. }
        | IpcDeclarationError::UnexpectedAuthTokenForMechanism { .. }
        | IpcDeclarationError::MissingAuthTokenForTokenFile
        | IpcDeclarationError::AuthTokenFormMismatch { .. } => PRINCIPAL_AUTH_CLASS,

        IpcDeclarationError::AuthorityTierExceedsFormMaximum { max_tier, .. } => {
            classify_caller_tier_escalation(*max_tier)
        }
        IpcDeclarationError::OperationExceedsAuthorityTier { actual_tier, .. } => {
            classify_caller_tier_escalation(*actual_tier)
        }

        IpcDeclarationError::PresenceNonceLengthOutOfRange { .. }
        | IpcDeclarationError::PresenceTtlOutOfRange { .. }
        | IpcDeclarationError::OperationDoesNotRequireLocalPresence { .. }
        | IpcDeclarationError::PresenceSurfaceMismatch { .. }
        | IpcDeclarationError::ZeroPresenceNonce
        | IpcDeclarationError::ZeroNonceDigest
        | IpcDeclarationError::ZeroTimestamp
        | IpcDeclarationError::PresenceExpiryNotAfterIssue { .. }
        | IpcDeclarationError::PresenceLifetimeExceedsFormTtl { .. }
        | IpcDeclarationError::ConsentTraceNotRecorded
        | IpcDeclarationError::PresenceNonceCommitModeRefused { .. }
        | IpcDeclarationError::SingleUseWrapper(_) => PRESENCE_REPLAY_OR_FORGERY_CLASS,

        IpcDeclarationError::ZeroCorrelationId
        | IpcDeclarationError::IdempotencyKeyNotPermittedForAnyLocalCaller
        | IpcDeclarationError::IdempotencyKeyPolicyMismatch { .. }
        | IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation { .. }
        | IpcDeclarationError::UnexpectedIdempotencyKeyForReadOnlyOperation { .. }
        | IpcDeclarationError::IdempotencyKeyCorrelationMismatch
        | IpcDeclarationError::IdempotencyPrimitive(_) => IDEMPOTENCY_UNTRUSTED_FRAME_CLASS,
    }
}

const fn classify_live_refusal(detail: &IpcLiveRefusalDetail) -> IpcClassification {
    match detail {
        IpcLiveRefusalDetail::ReceiptFormRefusal { .. }
        | IpcLiveRefusalDetail::PreParseFrameBoundExceeded { .. }
        | IpcLiveRefusalDetail::InboundQueueSaturated { .. } => FRAME_BOUNDARY_CLASS,
        IpcLiveRefusalDetail::UnselectedIdentifier { .. } => MEMBER_SELECTION_CLASS,
        IpcLiveRefusalDetail::LiveLeaseConflict => IDEMPOTENCY_REPLAY_OR_LEASE_CLASS,
        IpcLiveRefusalDetail::KeyPayloadMismatch => IDEMPOTENCY_UNTRUSTED_FRAME_CLASS,
        IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput => CLAIM_ONCE_REPLAY_CLASS,
        IpcLiveRefusalDetail::DeadlineExceeded { .. } => ADAPTER_EXECUTION_CLASS,
        IpcLiveRefusalDetail::OperationNotPermitted { operation } => {
            classify_operation_not_permitted(*operation)
        }
        IpcLiveRefusalDetail::InsufficientCallerAuthority { actual_tier, .. } => {
            classify_caller_tier_escalation(*actual_tier)
        }
        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed { .. }
        | IpcLiveRefusalDetail::ControlTokenFormMismatch { .. }
        | IpcLiveRefusalDetail::PrincipalIdentityMismatch { .. }
        | IpcLiveRefusalDetail::PrincipalFormMismatch { .. } => PRINCIPAL_AUTH_CLASS,
        IpcLiveRefusalDetail::PresenceConfirmationRequired { .. }
        | IpcLiveRefusalDetail::PresenceConfirmationRejected { .. } => PRESENCE_SAME_USER_CLASS,
        IpcLiveRefusalDetail::PresenceNonceFormMismatch { .. }
        | IpcLiveRefusalDetail::PresenceConfirmationExpired { .. }
        | IpcLiveRefusalDetail::PresenceBindingMismatch { .. } => PRESENCE_REPLAY_OR_FORGERY_CLASS,
        IpcLiveRefusalDetail::BoundaryDeclaration(declaration_error) => {
            classify_declaration_error(declaration_error)
        }
    }
}

pub(super) const fn classify_refusal_detail(detail: &IpcRefusalDetail) -> IpcClassification {
    match detail {
        IpcRefusalDetail::ReceiptFormRefusal { .. }
        | IpcRefusalDetail::PreParseFrameBoundExceeded { .. }
        | IpcRefusalDetail::InboundQueueSaturated { .. } => FRAME_BOUNDARY_CLASS,
        IpcRefusalDetail::UnselectedIdentifier { .. } => MEMBER_SELECTION_CLASS,
        IpcRefusalDetail::LiveLeaseConflict | IpcRefusalDetail::ReplayedFailure { .. } => {
            IDEMPOTENCY_REPLAY_OR_LEASE_CLASS
        }
        IpcRefusalDetail::KeyPayloadMismatch => IDEMPOTENCY_UNTRUSTED_FRAME_CLASS,
        IpcRefusalDetail::AlreadyClaimedSingleUseOutput => CLAIM_ONCE_REPLAY_CLASS,
        IpcRefusalDetail::DeadlineExceeded { .. } => ADAPTER_EXECUTION_CLASS,
        IpcRefusalDetail::OperationNotPermitted { operation } => {
            classify_operation_not_permitted(*operation)
        }
        IpcRefusalDetail::InsufficientCallerAuthority { actual_tier, .. } => {
            classify_caller_tier_escalation(*actual_tier)
        }
        IpcRefusalDetail::ControlPrincipalAuthenticationFailed { .. }
        | IpcRefusalDetail::ControlTokenFormMismatch { .. }
        | IpcRefusalDetail::PrincipalIdentityMismatch { .. }
        | IpcRefusalDetail::PrincipalFormMismatch { .. } => PRINCIPAL_AUTH_CLASS,
        IpcRefusalDetail::PresenceConfirmationRequired { .. }
        | IpcRefusalDetail::PresenceConfirmationRejected { .. } => PRESENCE_SAME_USER_CLASS,
        IpcRefusalDetail::PresenceNonceFormMismatch { .. }
        | IpcRefusalDetail::PresenceConfirmationExpired { .. }
        | IpcRefusalDetail::PresenceBindingMismatch { .. } => PRESENCE_REPLAY_OR_FORGERY_CLASS,
        IpcRefusalDetail::BoundaryDeclaration(declaration_error) => {
            classify_declaration_error(declaration_error)
        }
    }
}

impl IpcLiveRefusalDetail {
    /// Widens this live refusal variant infallibly into its identical [`IpcRefusalDetail`] variant.
    #[must_use]
    pub fn into_refusal_detail(self) -> IpcRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                IpcRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                IpcRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => IpcRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => IpcRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => IpcRefusalDetail::AlreadyClaimedSingleUseOutput,
            Self::PreParseFrameBoundExceeded {
                direction,
                actual_bytes,
                max_bound_bytes,
            } => IpcRefusalDetail::PreParseFrameBoundExceeded {
                direction,
                actual_bytes,
                max_bound_bytes,
            },
            Self::InboundQueueSaturated { max_queue_depth } => {
                IpcRefusalDetail::InboundQueueSaturated { max_queue_depth }
            }
            Self::DeadlineExceeded { deadline_millis } => {
                IpcRefusalDetail::DeadlineExceeded { deadline_millis }
            }
            Self::OperationNotPermitted { operation } => {
                IpcRefusalDetail::OperationNotPermitted { operation }
            }
            Self::InsufficientCallerAuthority {
                operation,
                required_tier,
                actual_tier,
            } => IpcRefusalDetail::InsufficientCallerAuthority {
                operation,
                required_tier,
                actual_tier,
            },
            Self::ControlPrincipalAuthenticationFailed { mechanism } => {
                IpcRefusalDetail::ControlPrincipalAuthenticationFailed { mechanism }
            }
            Self::ControlTokenFormMismatch {
                expected_form,
                actual_form,
            } => IpcRefusalDetail::ControlTokenFormMismatch {
                expected_form,
                actual_form,
            },
            Self::PrincipalIdentityMismatch {
                expected_principal,
                actual_principal,
            } => IpcRefusalDetail::PrincipalIdentityMismatch {
                expected_principal,
                actual_principal,
            },
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => IpcRefusalDetail::PrincipalFormMismatch {
                expected_form,
                actual_form,
            },
            Self::PresenceNonceFormMismatch {
                expected_form,
                actual_form,
            } => IpcRefusalDetail::PresenceNonceFormMismatch {
                expected_form,
                actual_form,
            },
            Self::PresenceConfirmationRequired { operation } => {
                IpcRefusalDetail::PresenceConfirmationRequired { operation }
            }
            Self::PresenceConfirmationRejected { operation, surface } => {
                IpcRefusalDetail::PresenceConfirmationRejected { operation, surface }
            }
            Self::PresenceConfirmationExpired {
                operation,
                expires_at_unix_millis,
                observed_at_unix_millis,
            } => IpcRefusalDetail::PresenceConfirmationExpired {
                operation,
                expires_at_unix_millis,
                observed_at_unix_millis,
            },
            Self::PresenceBindingMismatch { operation } => {
                IpcRefusalDetail::PresenceBindingMismatch { operation }
            }
            Self::BoundaryDeclaration(error) => IpcRefusalDetail::BoundaryDeclaration(error),
        }
    }

    /// Deterministically identifies the failed `XA-04` capability for this live refusal.
    #[must_use]
    pub fn failed_capability(&self) -> IpcFailedCapability {
        classify_live_refusal(self).failed_capability
    }

    /// Deterministically identifies the safe least-authority `XA-04` recovery action for this live refusal.
    #[must_use]
    pub fn recovery_action(&self) -> IpcRecoveryAction {
        classify_live_refusal(self).recovery_action
    }

    /// Deterministically identifies the countered `XA-09` supply-chain threat surface, if any.
    #[must_use]
    pub fn countered_threat(&self) -> Option<IpcSupplyChainThreatKind> {
        classify_live_refusal(self).countered_threat
    }
}

impl IpcRefusalDetail {
    /// Deterministically identifies the failed `XA-04` capability for this refusal detail.
    #[must_use]
    pub fn failed_capability(&self) -> IpcFailedCapability {
        classify_refusal_detail(self).failed_capability
    }

    /// Deterministically identifies the safe least-authority `XA-04` recovery action for this refusal detail.
    #[must_use]
    pub fn recovery_action(&self) -> IpcRecoveryAction {
        classify_refusal_detail(self).recovery_action
    }

    /// Deterministically identifies the countered `XA-09` supply-chain threat surface, if any.
    #[must_use]
    pub fn countered_threat(&self) -> Option<IpcSupplyChainThreatKind> {
        classify_refusal_detail(self).countered_threat
    }

    /// Partitions `self` in one exhaustive consuming match into a live refusal or a data-only `ReplayedFailure` outcome.
    #[must_use]
    pub fn into_narrowing(self) -> IpcRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot,
                })
            }
            Self::UnselectedIdentifier { identifier } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::UnselectedIdentifier {
                    identifier,
                })
            }
            Self::LiveLeaseConflict => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::LiveLeaseConflict)
            }
            Self::KeyPayloadMismatch => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::KeyPayloadMismatch)
            }
            Self::AlreadyClaimedSingleUseOutput => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput)
            }
            Self::PreParseFrameBoundExceeded {
                direction,
                actual_bytes,
                max_bound_bytes,
            } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
                    direction,
                    actual_bytes,
                    max_bound_bytes,
                })
            }
            Self::InboundQueueSaturated { max_queue_depth } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::InboundQueueSaturated {
                    max_queue_depth,
                })
            }
            Self::DeadlineExceeded { deadline_millis } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::DeadlineExceeded {
                    deadline_millis,
                })
            }
            Self::OperationNotPermitted { operation } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::OperationNotPermitted {
                    operation,
                })
            }
            Self::InsufficientCallerAuthority {
                operation,
                required_tier,
                actual_tier,
            } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::InsufficientCallerAuthority {
                    operation,
                    required_tier,
                    actual_tier,
                })
            }
            Self::ControlPrincipalAuthenticationFailed { mechanism } => {
                IpcRefusalDetailNarrowing::Live(
                    IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed { mechanism },
                )
            }
            Self::ControlTokenFormMismatch {
                expected_form,
                actual_form,
            } => IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::ControlTokenFormMismatch {
                expected_form,
                actual_form,
            }),
            Self::PrincipalIdentityMismatch {
                expected_principal,
                actual_principal,
            } => IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                expected_principal,
                actual_principal,
            }),
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::PrincipalFormMismatch {
                expected_form,
                actual_form,
            }),
            Self::PresenceNonceFormMismatch {
                expected_form,
                actual_form,
            } => IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::PresenceNonceFormMismatch {
                expected_form,
                actual_form,
            }),
            Self::PresenceConfirmationRequired { operation } => IpcRefusalDetailNarrowing::Live(
                IpcLiveRefusalDetail::PresenceConfirmationRequired { operation },
            ),
            Self::PresenceConfirmationRejected { operation, surface } => {
                IpcRefusalDetailNarrowing::Live(
                    IpcLiveRefusalDetail::PresenceConfirmationRejected { operation, surface },
                )
            }
            Self::PresenceConfirmationExpired {
                operation,
                expires_at_unix_millis,
                observed_at_unix_millis,
            } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::PresenceConfirmationExpired {
                    operation,
                    expires_at_unix_millis,
                    observed_at_unix_millis,
                })
            }
            Self::PresenceBindingMismatch { operation } => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::PresenceBindingMismatch {
                    operation,
                })
            }
            Self::BoundaryDeclaration(error) => {
                IpcRefusalDetailNarrowing::Live(IpcLiveRefusalDetail::BoundaryDeclaration(error))
            }
            Self::ReplayedFailure { outcome } => {
                IpcRefusalDetailNarrowing::ReplayedFailure(outcome)
            }
        }
    }
}
