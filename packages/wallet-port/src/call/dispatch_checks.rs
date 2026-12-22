//! Telemetry helpers, pre-dispatch isolation and exhaustive composition-refusal mapping, and post-port output conformance verification for [`super::dispatch::call_wallet`].

use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentFormDescriptor, SignedIntentReceiptParams,
};

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapper,
};

use crate::acceptance::WalletCompositionRefusal;
use crate::declaration::{
    WalletDeclarationError, WalletIdentifier, WalletInputForms, WalletInputSlot,
    WalletOperationKind, WalletOutput, WalletOutputForms, WalletOutputSlot,
    WalletPresenceTicketPolicy, WalletSessionBindingReceiptParams, WalletStagePlanParams,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
    WalletAccessScopeRefusal, WalletCompositionContractRefusal, WalletError,
    WalletFailedCapability, WalletRecoveryAction, WalletRefusedSlot, WalletSecretIsolationRefusal,
};

use super::interface::WalletCallReturn;
use super::telemetry::{emit_error_event, emit_success_event};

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

pub(super) fn pre_dispatch_refusal(
    failed_capability: WalletFailedCapability,
    member_id: WalletIdentifier,
    recovery_action: WalletRecoveryAction,
    detail: LiveWalletRefusalDetail,
    unconsumed_presence_ticket: Option<SingleUseWrapper>,
    stage: &'static str,
    duration_micros: u64,
) -> WalletError {
    let error = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability,
        member_id: Some(member_id),
        recovery_action,
        detail,
        unconsumed_presence_ticket,
    });
    emit_error_event(&error, stage, duration_micros);
    error
}

fn post_port_refusal(
    member_id: WalletIdentifier,
    expected_operation: WalletOperationKind,
    detail: LiveWalletRefusalDetail,
    duration_micros: u64,
) -> WalletError {
    let error = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::for_operation(expected_operation),
        member_id: Some(member_id),
        recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
        detail,
        unconsumed_presence_ticket: None,
    });
    emit_error_event(&error, "post_port_output_conformance", duration_micros);
    error
}

pub(super) fn verify_post_port_output(
    member_id: WalletIdentifier,
    expected_output_forms: WalletOutputForms,
    presence_ticket_policy: WalletPresenceTicketPolicy,
    expected_presence_ticket_form: Option<SingleUseFormDescriptor>,
    output: WalletOutput,
    duration_micros: u64,
) -> WalletCallReturn {
    if output.operation != expected_output_forms.operation {
        return Err(post_port_refusal(
            member_id,
            expected_output_forms.operation,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Operation {
                    received: output.operation,
                },
            },
            duration_micros,
        ));
    }
    if output.verified_session.form_descriptor() != expected_output_forms.verified_session_form {
        return Err(post_port_refusal(
            member_id,
            expected_output_forms.operation,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Output {
                    slot: WalletOutputSlot::VerifiedSessionBinding,
                },
            },
            duration_micros,
        ));
    }
    if let Err(err) = output
        .verified_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: expected_output_forms.verified_session_form,
        })
    {
        return Err(post_port_refusal(
            member_id,
            expected_output_forms.operation,
            LiveWalletRefusalDetail::DeclarationValidation {
                error: Box::new(err),
            },
            duration_micros,
        ));
    }

    match expected_output_forms.emitted_signed_intent_form {
        None => {
            if output.signed_intent.is_some() {
                return Err(post_port_refusal(
                    member_id,
                    expected_output_forms.operation,
                    LiveWalletRefusalDetail::ReceiptFormRefusal {
                        refused_slot: WalletRefusedSlot::Output {
                            slot: WalletOutputSlot::SignedIntent,
                        },
                    },
                    duration_micros,
                ));
            }
        }
        Some(expected_form) => match output.signed_intent.as_ref() {
            None => {
                return Err(post_port_refusal(
                    member_id,
                    expected_output_forms.operation,
                    LiveWalletRefusalDetail::EmittedSignedIntentForm {
                        expected_form,
                        actual_form: None,
                    },
                    duration_micros,
                ));
            }
            Some(signed_intent) => {
                let actual_form: SignedIntentFormDescriptor = signed_intent.form_descriptor();
                if actual_form != expected_form {
                    return Err(post_port_refusal(
                        member_id,
                        expected_output_forms.operation,
                        LiveWalletRefusalDetail::EmittedSignedIntentForm {
                            expected_form,
                            actual_form: Some(actual_form),
                        },
                        duration_micros,
                    ));
                }
                if let Err(err) = signed_intent.decode_receipt(SignedIntentReceiptParams {
                    accepted_form: expected_form,
                }) {
                    return Err(post_port_refusal(
                        member_id,
                        expected_output_forms.operation,
                        LiveWalletRefusalDetail::DeclarationValidation {
                            error: Box::new(WalletDeclarationError::IntentAndVoucherForms(err)),
                        },
                        duration_micros,
                    ));
                }
            }
        },
    }

    let expected_commit_receipt =
        expected_presence_ticket_form.map(|form_descriptor| SingleUseCommitReceipt {
            form_descriptor,
            commit_mode: SingleUseCommitMode::OutputEmission,
        });
    if output.presence_commit_receipt != expected_commit_receipt {
        return Err(post_port_refusal(
            member_id,
            expected_output_forms.operation,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: presence_ticket_policy,
                    actual_form: output
                        .presence_commit_receipt
                        .map(|receipt| receipt.form_descriptor),
                },
            },
            duration_micros,
        ));
    }

    emit_success_event(&output, member_id, duration_micros);
    Ok(output)
}
