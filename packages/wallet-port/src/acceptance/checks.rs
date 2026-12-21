//! Pure deterministic validation stages invoked by [`super::accept_wallet_forms`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    WalletCrossSlotRelation, WalletInputForms, WalletOperationKind, WalletOutputForms,
    WalletOutputSlotInheritance, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
};

use super::interface::{
    AcceptWalletFormsParams, AcceptWalletFormsPayload, AcceptWalletFormsReturn,
    WalletCompositionRefusal,
};

enum ValidatedOperationSlot {
    InspectActiveSession,
    SignExplicitNonceIntent(WalletSigningRequestFormDescriptor),
}

fn check_execution_scope(
    execution_scope: IdempotencyScopeKind,
) -> Result<(), WalletCompositionRefusal> {
    match execution_scope {
        IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall => Ok(()),
        IdempotencyScopeKind::SagaRun
        | IdempotencyScopeKind::SagaCompensation
        | IdempotencyScopeKind::SagaFinalizer => {
            Err(WalletCompositionRefusal::ExecutionScopeUnsupported {
                actual_scope: execution_scope,
            })
        }
    }
}

fn check_member_namespace_and_operation(
    params: &AcceptWalletFormsParams,
    input_operation: WalletOperationKind,
) -> Result<(), WalletCompositionRefusal> {
    let member_id = params.declaration.member_id();
    let target_namespace = params.plan_params.target_chain_id().namespace();
    if !member_id.admits_caip2_namespace(target_namespace) {
        return Err(WalletCompositionRefusal::NamespaceUnsupportedByMember {
            member_id,
            namespace: target_namespace,
        });
    }
    let plan_session_form = params.plan_params.expected_session_form();
    if plan_session_form.wallet_identifier() != member_id {
        return Err(WalletCompositionRefusal::PlanSessionFormMemberMismatch {
            declared_member: member_id,
            plan_session_form,
        });
    }
    let expected_operation = params.plan_params.operation();
    if !params
        .declaration
        .accepted_operations()
        .contains(&expected_operation)
    {
        return Err(WalletCompositionRefusal::OperationNotAcceptedByMember {
            member_id,
            operation: expected_operation,
        });
    }
    if input_operation != expected_operation {
        return Err(WalletCompositionRefusal::InputOperationMismatch {
            expected_operation,
            actual_operation: input_operation,
        });
    }
    Ok(())
}

fn check_holder_access_scope_and_bounds(
    params: &AcceptWalletFormsParams,
) -> Result<(), WalletCompositionRefusal> {
    let member_id = params.declaration.member_id();
    let access_scope = params.declaration.access_scope();
    if !access_scope.admits_chain(params.plan_params.target_chain_id()) {
        return Err(WalletCompositionRefusal::ChainOutsideMemberScope {
            member_id,
            chain_id: Box::new(params.plan_params.target_chain_id().clone()),
        });
    }
    if !access_scope.admits_account(params.plan_params.expected_signer_account()) {
        return Err(WalletCompositionRefusal::AccountOutsideMemberScope {
            member_id,
            account: Box::new(params.plan_params.expected_signer_account().clone()),
        });
    }
    let expected_principal_form = params
        .plan_params
        .expected_signing_protocol()
        .principal_form();
    for contract in params.plan_params.allowed_target_contracts() {
        if !access_scope.admits_target_contract(contract)
            || contract.form_descriptor() != expected_principal_form
        {
            return Err(WalletCompositionRefusal::TargetContractOutsideMemberScope {
                member_id,
                contract: Box::new(contract.clone()),
                expected_principal_form,
            });
        }
    }
    for &action_kind in params.plan_params.allowed_actions() {
        if !access_scope.admits_action(action_kind) {
            return Err(WalletCompositionRefusal::ActionOutsideMemberScope {
                member_id,
                action_kind,
            });
        }
    }
    let plan_bounds = params.plan_params.call_bounds();
    let member_bounds = params.declaration.call_bounds();
    if plan_bounds.signing_deadline_millis() > member_bounds.signing_deadline_millis()
        || plan_bounds.max_rpc_response_bytes() > member_bounds.max_rpc_response_bytes()
        || plan_bounds.max_transient_retries() > member_bounds.max_transient_retries()
    {
        return Err(
            WalletCompositionRefusal::PlanCallBoundsExceedMemberCeiling {
                plan_bounds: Box::new(plan_bounds),
                member_bounds: Box::new(member_bounds),
            },
        );
    }
    Ok(())
}

fn check_session_slot(
    params: &AcceptWalletFormsParams,
    actual_form: WalletSessionFormDescriptor,
) -> Result<(), WalletCompositionRefusal> {
    let expected_form = params.plan_params.expected_session_form();
    if actual_form != expected_form
        || !params
            .declaration
            .accepted_session_forms()
            .contains(&actual_form)
    {
        return Err(WalletCompositionRefusal::SessionSlotFormMismatch {
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

fn check_signing_request_slot(
    params: &AcceptWalletFormsParams,
    input_forms: WalletInputForms,
) -> Result<ValidatedOperationSlot, WalletCompositionRefusal> {
    let member_id = params.declaration.member_id();
    match input_forms.operation {
        WalletOperationKind::InspectActiveSession => match input_forms.signing_request_form {
            None => Ok(ValidatedOperationSlot::InspectActiveSession),
            Some(actual_form) => {
                Err(WalletCompositionRefusal::UnexpectedSigningRequestSlot { actual_form })
            }
        },
        WalletOperationKind::SignExplicitNonceIntent => {
            let compatible_form = input_forms.session_form.compatible_signing_request_form();
            let expected_form = params
                .plan_params
                .expected_signing_request_form()
                .unwrap_or(compatible_form);
            match input_forms.signing_request_form {
                None => Err(WalletCompositionRefusal::MissingSigningRequestSlot { expected_form }),
                Some(actual_form) => {
                    if actual_form != compatible_form
                        || Some(actual_form) != params.plan_params.expected_signing_request_form()
                        || !actual_form.admits_wallet_identifier(member_id)
                        || !params
                            .declaration
                            .accepted_signing_request_forms()
                            .contains(&actual_form)
                    {
                        return Err(WalletCompositionRefusal::SigningRequestSlotFormMismatch {
                            expected_form,
                            actual_form,
                        });
                    }
                    Ok(ValidatedOperationSlot::SignExplicitNonceIntent(actual_form))
                }
            }
        }
    }
}

fn check_signing_schemes_and_commitment(
    params: &AcceptWalletFormsParams,
    signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
) -> Result<(), WalletCompositionRefusal> {
    let member_id = params.declaration.member_id();
    for &scheme_id in params.plan_params.allowed_signing_schemes() {
        if !params
            .declaration
            .supported_signing_schemes()
            .contains(&scheme_id)
        {
            return Err(WalletCompositionRefusal::UnsupportedSigningScheme {
                member_id,
                scheme_id,
            });
        }
    }
    if let Some(actual_form) = signer_commitment_form {
        if !params
            .declaration
            .accepted_signer_commitment_forms()
            .contains(&actual_form)
        {
            return Err(WalletCompositionRefusal::SignerCommitmentFormNotAccepted {
                member_id,
                actual_form,
            });
        }
        if !params
            .plan_params
            .allowed_signing_schemes()
            .iter()
            .any(|&scheme| actual_form.admits_scheme(scheme))
        {
            return Err(
                WalletCompositionRefusal::SignerCommitmentDisjointFromPlanSchemes { actual_form },
            );
        }
    }
    Ok(())
}

fn check_pq_rotation_anchor_slot(
    params: &AcceptWalletFormsParams,
    pq_rotation_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
) -> Result<(), WalletCompositionRefusal> {
    let required_policy = params.plan_params.pq_anchor_requirement();
    if !required_policy.admits_form(pq_rotation_anchor_form) {
        return Err(WalletCompositionRefusal::PqAnchorPolicyUnsatisfied {
            required_policy,
            actual_form: pq_rotation_anchor_form,
        });
    }
    if let Some(actual_form) = pq_rotation_anchor_form
        && !params
            .declaration
            .accepted_pq_anchor_forms()
            .contains(&actual_form)
    {
        return Err(WalletCompositionRefusal::PqAnchorFormNotAcceptedByMember {
            member_id: params.declaration.member_id(),
            actual_form,
        });
    }
    Ok(())
}

fn check_presence_ticket_slot(
    params: &AcceptWalletFormsParams,
    presence_ticket_form: Option<SingleUseFormDescriptor>,
) -> Result<(), WalletCompositionRefusal> {
    if let Some(actual_form) = presence_ticket_form {
        match actual_form.payload_kind() {
            SingleUsePayloadKind::Secret => {
                return Err(WalletCompositionRefusal::SecretSingleUseTicketForbidden {
                    actual_form,
                });
            }
            SingleUsePayloadKind::Public => {}
        }
    }
    let required_policy = params.plan_params.presence_ticket_policy();
    if !required_policy.admits_single_use_form(presence_ticket_form) {
        return Err(WalletCompositionRefusal::PresenceTicketPolicyUnsatisfied {
            required_policy,
            actual_form: presence_ticket_form,
        });
    }
    if let Some(actual_form) = presence_ticket_form {
        let payload_kind = actual_form.payload_kind();
        if !params
            .declaration
            .accepted_presence_ticket_payload_kinds()
            .contains(&payload_kind)
        {
            return Err(
                WalletCompositionRefusal::PresenceTicketPayloadNotAcceptedByMember {
                    member_id: params.declaration.member_id(),
                    payload_kind,
                    scope: actual_form.scope(),
                    public_material_kind: actual_form.public_material_kind(),
                },
            );
        }
    }
    Ok(())
}

fn check_session_auth_secret_slot(
    params: &AcceptWalletFormsParams,
    session_auth_secret_form: Option<SecretFormDescriptor>,
) -> Result<(), WalletCompositionRefusal> {
    if let Some(actual_form) = session_auth_secret_form {
        if params
            .declaration
            .isolation_posture()
            .verify_secret_isolation(actual_form)
            .is_err()
        {
            return Err(
                WalletCompositionRefusal::ForbiddenSecretMaterialInWalletSlot {
                    custody_class: actual_form.custody_class(),
                    material_kind: actual_form.material_kind(),
                    actual_form,
                },
            );
        }
        let member_policy = params.declaration.session_auth_policy();
        let plan_policy = params.plan_params.session_auth_policy();
        if !member_policy.admits_secret_form(Some(actual_form))
            || !plan_policy.admits_secret_form(Some(actual_form))
        {
            return Err(
                WalletCompositionRefusal::SessionAuthSecretDisallowedByPolicy {
                    member_policy,
                    plan_policy,
                    actual_form,
                },
            );
        }
    }
    Ok(())
}

fn check_declaration_relations_and_inheritance(
    params: &AcceptWalletFormsParams,
    input_forms: WalletInputForms,
) -> Result<(), WalletCompositionRefusal> {
    let operation = input_forms.operation;
    let is_sign = match operation {
        WalletOperationKind::InspectActiveSession => false,
        WalletOperationKind::SignExplicitNonceIntent => true,
    };
    let is_chain_pq = match params.plan_params.target_chain_id().namespace() {
        Caip2ChainNamespace::Eip155 => false,
        Caip2ChainNamespace::ChainPq => true,
    };
    let requires_pq_authority = is_chain_pq
        || params
            .plan_params
            .allowed_actions()
            .contains(&IntentActionKind::RotatePqKeyCommitment);

    for missing_relation in WalletCrossSlotRelation::ALL {
        let is_required = match missing_relation {
            WalletCrossSlotRelation::SingleUseAndSecretSlotsEnforceSigningOnlyIsolation => true,
            WalletCrossSlotRelation::SignerCommitmentAdmitsExpectedScheme => {
                input_forms.signer_commitment_form.is_some()
            }
            WalletCrossSlotRelation::ChainPqAndRotationEnforceMlDsa87Authority => {
                requires_pq_authority
            }
            WalletCrossSlotRelation::SessionAndRequestAgreeOnChainAndAccount
            | WalletCrossSlotRelation::TargetAndActionWithinHolderAccessScope
            | WalletCrossSlotRelation::SignedIntentPreservesUnsignedFieldsUnchanged => is_sign,
        };
        if is_required
            && !params
                .declaration
                .required_cross_slot_relations()
                .contains(&missing_relation)
        {
            return Err(WalletCompositionRefusal::MissingRequiredCrossSlotRelation {
                operation,
                missing_relation,
            });
        }
    }

    for missing_rule in WalletOutputSlotInheritance::rules_for_operation(operation) {
        if !params
            .declaration
            .output_inheritance_rules()
            .contains(&missing_rule)
        {
            return Err(WalletCompositionRefusal::MissingOutputInheritanceRule {
                operation,
                missing_rule,
            });
        }
    }
    Ok(())
}

pub(super) fn evaluate_wallet_forms(
    params: &AcceptWalletFormsParams,
    payload: AcceptWalletFormsPayload,
) -> AcceptWalletFormsReturn {
    check_execution_scope(params.execution_scope)?;
    check_member_namespace_and_operation(params, payload.input_forms.operation)?;
    check_holder_access_scope_and_bounds(params)?;
    check_session_slot(params, payload.input_forms.session_form)?;
    let validated_operation = check_signing_request_slot(params, payload.input_forms)?;
    check_signing_schemes_and_commitment(params, payload.input_forms.signer_commitment_form)?;
    check_pq_rotation_anchor_slot(params, payload.input_forms.pq_rotation_anchor_form)?;
    check_presence_ticket_slot(params, payload.input_forms.presence_ticket_form)?;
    check_session_auth_secret_slot(params, payload.input_forms.session_auth_secret_form)?;
    check_declaration_relations_and_inheritance(params, payload.input_forms)?;

    let output_forms = match validated_operation {
        ValidatedOperationSlot::InspectActiveSession => WalletOutputForms {
            operation: WalletOperationKind::InspectActiveSession,
            verified_session_form: payload.input_forms.session_form,
            emitted_signed_intent_form: None,
            inheritance: WalletOutputSlotInheritance::canonical(),
        },
        ValidatedOperationSlot::SignExplicitNonceIntent(request_form) => WalletOutputForms {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            verified_session_form: payload.input_forms.session_form,
            emitted_signed_intent_form: Some(request_form.emitted_signed_intent_form()),
            inheritance: WalletOutputSlotInheritance::canonical(),
        },
    };
    Ok(output_forms)
}
