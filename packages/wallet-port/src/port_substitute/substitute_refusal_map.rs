//! Isolation and exhaustive `WalletCompositionRefusal` mapping helpers for [`super::substitute_invoke`].

use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::acceptance::WalletCompositionRefusal;
use crate::declaration::{
    WalletDeclarationError, WalletInputForms, WalletInputSlot, WalletPresenceTicketPolicy,
    WalletStagePlanParams,
};
use crate::error::{
    LiveWalletRefusalDetail, WalletAccessScopeRefusal, WalletCompositionContractRefusal,
    WalletRecoveryAction, WalletRefusedSlot, WalletSecretIsolationRefusal,
};

pub(super) fn map_isolation_declaration_error(
    error: WalletDeclarationError,
    policy: WalletPresenceTicketPolicy,
    input_forms: WalletInputForms,
) -> LiveWalletRefusalDetail {
    match error {
        WalletDeclarationError::CustodySecretForbiddenInExternalWallet { material_kind }
        | WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
            material_kind,
        } => LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                material_kind,
                custody_class: material_kind.custody_class(),
            },
        },
        WalletDeclarationError::SecretSingleUseTicketForbiddenInExternalWallet => {
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy,
                    actual_form: input_forms.presence_ticket_form,
                },
            }
        }
        WalletDeclarationError::InvalidPresenceTicketForm { actual_form } => {
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy,
                    actual_form: Some(actual_form),
                },
            }
        }
        other @ (WalletDeclarationError::SecretWrapper(_)
        | WalletDeclarationError::SingleUseWrapper(_)
        | WalletDeclarationError::IdempotencyPrimitive(_)
        | WalletDeclarationError::DeploymentIdentity(_)
        | WalletDeclarationError::KeyCommitment(_)
        | WalletDeclarationError::IntentAndVoucherForms(_)
        | WalletDeclarationError::EmptyProductEncoding
        | WalletDeclarationError::ProductEncodingExceedsMaximum { .. }
        | WalletDeclarationError::TruncatedEncodingFrame { .. }
        | WalletDeclarationError::InvalidFixedEncodingLength { .. }
        | WalletDeclarationError::TrailingEncodingBytes { .. }
        | WalletDeclarationError::EncodingLengthOverflow
        | WalletDeclarationError::UnsupportedEncodingVersion { .. }
        | WalletDeclarationError::NonCanonicalReencoding
        | WalletDeclarationError::UnknownIdentifierName { .. }
        | WalletDeclarationError::UnknownWireCode { .. }
        | WalletDeclarationError::DigestContextExceedsMaximum { .. }
        | WalletDeclarationError::DigestTranscriptLengthOverflow { .. }
        | WalletDeclarationError::UnexpectedTransportAuthSecret
        | WalletDeclarationError::SagaRunScopeKeyRefused
        | WalletDeclarationError::Caip10LengthOutOfBounds { .. }
        | WalletDeclarationError::InvalidCaip10AccountSyntax { .. }
        | WalletDeclarationError::Caip10PrincipalNamespaceMismatch { .. }
        | WalletDeclarationError::NamespaceUnsupportedByWalletMember { .. }
        | WalletDeclarationError::SessionProtocolMismatch { .. }
        | WalletDeclarationError::SessionFormMismatch { .. }
        | WalletDeclarationError::SigningRequestFormMismatch { .. }
        | WalletDeclarationError::SessionWalletMemberMismatch { .. }
        | WalletDeclarationError::AccountChainIdMismatch { .. }
        | WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction { .. }
        | WalletDeclarationError::ZeroTargetContract
        | WalletDeclarationError::ZeroActingIdentity
        | WalletDeclarationError::ZeroIntentExpiry
        | WalletDeclarationError::ZeroEip712DomainSeparator
        | WalletDeclarationError::ZeroEip712StructHash
        | WalletDeclarationError::ZeroUnsignedIntentDigest
        | WalletDeclarationError::ZeroSignerKeyCommitment
        | WalletDeclarationError::CallPayloadLengthOutOfBounds { .. }
        | WalletDeclarationError::SigningDeadlineOutOfBounds { .. }
        | WalletDeclarationError::RpcResponseCeilingOutOfBounds { .. }
        | WalletDeclarationError::ChainPqRpcResponseCeilingBelowFloor { .. }
        | WalletDeclarationError::EmptyWalletRpcResponse
        | WalletDeclarationError::WalletRpcResponseExceedsCeiling { .. }
        | WalletDeclarationError::TransientRetryAttemptsExceedMaximum { .. }
        | WalletDeclarationError::UnexpectedBackoffWithoutRetries
        | WalletDeclarationError::MissingBackoffForRetries
        | WalletDeclarationError::RetryBackoffOutOfBounds { .. }
        | WalletDeclarationError::ScopeCollectionExceedsMaximum { .. }
        | WalletDeclarationError::ScopeAccountOutsideAllowedChains { .. }
        | WalletDeclarationError::ScopeContractPrincipalFormUnsupported { .. }
        | WalletDeclarationError::EmptyRequiredDeclarationSet { .. }
        | WalletDeclarationError::PlanOperationRequestFormInconsistent { .. }
        | WalletDeclarationError::PlanPqAnchorPolicyInsufficient { .. }
        | WalletDeclarationError::DeclarationScopeMemberMismatch { .. }
        | WalletDeclarationError::DeclarationSessionFormBelongsToDifferentMember {
            ..
        }
        | WalletDeclarationError::DeclarationRequestFormsMismatchSessionForms
        | WalletDeclarationError::DeclarationEmittedFormsMismatchRequestForms
        | WalletDeclarationError::DeclarationMissingMlDsa87ForPqOrRotation
        | WalletDeclarationError::DeclarationMissingRequiredPqAnchorForms) => {
            LiveWalletRefusalDetail::DeclarationValidation {
                error: Box::new(other),
            }
        }
    }
}

pub(super) fn map_composition_refusal(
    refusal: WalletCompositionRefusal,
    plan_params: &WalletStagePlanParams,
    input_forms: WalletInputForms,
) -> (WalletRecoveryAction, LiveWalletRefusalDetail) {
    let first_allowed_action = plan_params
        .allowed_actions()
        .iter()
        .next()
        .copied()
        .unwrap_or(IntentActionKind::Lock);
    match refusal {
        WalletCompositionRefusal::ForbiddenSecretMaterialInWalletSlot {
            custody_class,
            material_kind,
            actual_form: _,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                    material_kind,
                    custody_class,
                },
            },
        ),
        WalletCompositionRefusal::SecretSingleUseTicketForbidden { actual_form } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: plan_params.presence_ticket_policy(),
                    actual_form: Some(actual_form),
                },
            },
        ),
        WalletCompositionRefusal::PresenceTicketPolicyUnsatisfied {
            required_policy,
            actual_form,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: required_policy,
                    actual_form,
                },
            },
        ),
        WalletCompositionRefusal::PresenceTicketPayloadNotAcceptedByMember { .. } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: plan_params.presence_ticket_policy(),
                    actual_form: input_forms.presence_ticket_form,
                },
            },
        ),
        WalletCompositionRefusal::SessionAuthSecretDisallowedByPolicy { actual_form, .. } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::UnexpectedTransportAuthToken {
                    actual_form,
                },
            },
        ),
        WalletCompositionRefusal::NamespaceUnsupportedByMember {
            member_id,
            namespace,
        } => (
            WalletRecoveryAction::SelectConfiguredMember,
            LiveWalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier: member_id,
                namespace,
                protocol: plan_params.expected_signing_protocol(),
            },
        ),
        WalletCompositionRefusal::OperationNotAcceptedByMember {
            member_id: _,
            operation,
        } => (
            WalletRecoveryAction::SelectConfiguredMember,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Operation {
                    received: operation,
                },
            },
        ),
        WalletCompositionRefusal::InputOperationMismatch {
            expected_operation: _,
            actual_operation,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Operation {
                    received: actual_operation,
                },
            },
        ),
        WalletCompositionRefusal::PlanSessionFormMemberMismatch { .. } => (
            WalletRecoveryAction::SelectConfiguredMember,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Input {
                    slot: WalletInputSlot::SessionBinding,
                },
            },
        ),
        WalletCompositionRefusal::SessionSlotFormMismatch { .. }
        | WalletCompositionRefusal::UnexpectedSigningRequestSlot { .. }
        | WalletCompositionRefusal::MissingSigningRequestSlot { .. }
        | WalletCompositionRefusal::SigningRequestSlotFormMismatch { .. }
        | WalletCompositionRefusal::SignerCommitmentFormNotAccepted { .. }
        | WalletCompositionRefusal::SignerCommitmentDisjointFromPlanSchemes { .. }
        | WalletCompositionRefusal::PqAnchorPolicyUnsatisfied { .. }
        | WalletCompositionRefusal::PqAnchorFormNotAcceptedByMember { .. } => {
            let slot = refusal
                .refused_input_slot()
                .unwrap_or(WalletInputSlot::SessionBinding);
            (
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::ReceiptFormRefusal {
                    refused_slot: WalletRefusedSlot::Input { slot },
                },
            )
        }
        WalletCompositionRefusal::ChainOutsideMemberScope {
            member_id: _,
            chain_id,
        } => (
            WalletRecoveryAction::SwitchChainOrAccount,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Chain { chain_id },
            },
        ),
        WalletCompositionRefusal::AccountOutsideMemberScope {
            member_id: _,
            account,
        } => (
            WalletRecoveryAction::SwitchChainOrAccount,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Account { account },
            },
        ),
        WalletCompositionRefusal::TargetContractOutsideMemberScope {
            member_id: _,
            contract,
            expected_principal_form,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::TargetContract {
                    target_contract: contract,
                    expected_principal_form,
                },
            },
        ),
        WalletCompositionRefusal::ActionOutsideMemberScope {
            member_id: _,
            action_kind,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Action { action_kind },
            },
        ),
        WalletCompositionRefusal::UnsupportedSigningScheme {
            member_id: _,
            scheme_id,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SignerAuthority {
                action_kind: first_allowed_action,
                actual_scheme: scheme_id,
                pq_anchor_form: input_forms.pq_rotation_anchor_form,
                signer_commitment_form: input_forms.signer_commitment_form,
            },
        ),
        WalletCompositionRefusal::ExecutionScopeUnsupported { actual_scope } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnsupportedExecutionScope {
                    actual_scope,
                },
            },
        ),
        WalletCompositionRefusal::PlanCallBoundsExceedMemberCeiling {
            plan_bounds,
            member_bounds,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::CallBoundsExceedMemberCeiling {
                    plan_bounds,
                    member_bounds,
                },
            },
        ),
        WalletCompositionRefusal::MissingRequiredCrossSlotRelation {
            operation,
            missing_relation,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::MissingRequiredCrossSlotRelation {
                    operation,
                    missing_relation,
                },
            },
        ),
        WalletCompositionRefusal::MissingOutputInheritanceRule {
            operation,
            missing_rule,
        } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::MissingOutputInheritanceRule {
                    operation,
                    missing_rule,
                },
            },
        ),
        WalletCompositionRefusal::UnknownRefusalKindName { unrecognized_name } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName {
                    unrecognized_name,
                },
            },
        ),
        WalletCompositionRefusal::UnknownRefusalKindWireCode { wire_code } => (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode {
                    wire_code,
                },
            },
        ),
    }
}
