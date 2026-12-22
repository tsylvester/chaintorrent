//! Shared `test-support` active-session validation, pinning, and consumer baseline helpers for [`super::contract_producer`] and [`super::contract_consumer`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalId};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, PqKeyCommitment,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountId, WalletCallBounds, WalletIdentifier, WalletMemberDeclaration,
    WalletOperationKind, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionBinding, WalletSessionBindingReceiptParams,
    WalletSessionBindingView, WalletSessionFormDescriptor, WalletSigningRequest,
    WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
};

use super::contract_fixtures::{
    build_scoped_plan_params, synthesize_scoped_pq_anchor, synthesize_scoped_session,
    synthesize_scoped_signing_request,
};
use super::contract_types::derive_case_seed;

pub(super) struct ConsumerBaseline {
    pub(super) plan_params: WalletStagePlanParams,
    pub(super) account: Caip10AccountId,
    pub(super) scheme: SignatureSchemeId,
    pub(super) signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) session_binding: WalletSessionBinding,
    pub(super) signing_request: Option<WalletSigningRequest>,
    pub(super) pq_rotation_anchor: Option<PqKeyCommitment>,
}

pub(super) struct ConsumerBaselineParams<'a> {
    pub(super) declaration: &'a WalletMemberDeclaration,
    pub(super) session_form: WalletSessionFormDescriptor,
    pub(super) pinned_active: Option<&'a PinnedActiveSession>,
    pub(super) operation: WalletOperationKind,
    pub(super) call_bounds: WalletCallBounds,
    pub(super) base_seed: [u8; 32],
    pub(super) domain_tags: [u8; 3],
    pub(super) case_index: u32,
}

pub(super) fn build_consumer_baseline_for_session(
    params: ConsumerBaselineParams<'_>,
) -> Result<ConsumerBaseline, String> {
    let ConsumerBaselineParams {
        declaration,
        session_form,
        pinned_active,
        operation,
        call_bounds,
        base_seed,
        domain_tags,
        case_index,
    } = params;
    let (plan_params, account, contract, action, scheme, session_binding, signer_key_commitment) =
        match pinned_active {
            Some(pinned) if pinned.session_form == session_form => {
                let plan_params = build_pinned_plan_params(
                    pinned,
                    operation,
                    WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    declaration.session_auth_policy(),
                    call_bounds,
                )?;
                let (action, contract) = select_pinned_action_and_contract(pinned, case_index)?;
                (
                    plan_params,
                    pinned.view.active_account.clone(),
                    contract,
                    action,
                    pinned.view.signer_scheme,
                    pinned.session_binding.clone(),
                    pinned.view.signer_key_commitment,
                )
            }
            Some(_) | None => {
                let (plan_params, account, contract, action, scheme) = build_scoped_plan_params(
                    declaration,
                    session_form,
                    operation,
                    WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    declaration.session_auth_policy(),
                    call_bounds,
                )?;
                let (session_binding, signer_key_commitment) = synthesize_scoped_session(
                    derive_case_seed(base_seed, domain_tags[0], case_index),
                    session_form,
                    &account,
                    scheme,
                )?;
                (
                    plan_params,
                    account,
                    contract,
                    action,
                    scheme,
                    session_binding,
                    signer_key_commitment,
                )
            }
        };
    let signing_request = match operation {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => Some(synthesize_scoped_signing_request(
            derive_case_seed(base_seed, domain_tags[1], case_index),
            session_form.compatible_signing_request_form(),
            &account,
            &contract,
            action,
            scheme,
            signer_key_commitment,
        )?),
    };
    let pq_rotation_anchor = match plan_params.pq_anchor_requirement() {
        WalletPqAnchorRequirement::NotRequired => None,
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87 => declaration
            .accepted_pq_anchor_forms()
            .iter()
            .next()
            .copied()
            .map(|form| {
                synthesize_scoped_pq_anchor(
                    derive_case_seed(base_seed, domain_tags[2], case_index),
                    form,
                )
            })
            .transpose()?,
        WalletPqAnchorRequirement::RotationGuardedMlDsa87 => Some(synthesize_scoped_pq_anchor(
            derive_case_seed(base_seed, domain_tags[2], case_index),
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        )?),
    };
    Ok(ConsumerBaseline {
        plan_params,
        account,
        scheme,
        signer_key_commitment,
        session_binding,
        signing_request,
        pq_rotation_anchor,
    })
}

pub(super) struct PinnedActiveSession {
    pub(super) session_binding: WalletSessionBinding,
    pub(super) session_form: WalletSessionFormDescriptor,
    pub(super) view: WalletSessionBindingView,
    pub(super) allowed_actions: BTreeSet<IntentActionKind>,
    pub(super) allowed_contracts: BTreeSet<PrincipalId>,
}

pub(super) fn validate_active_session(
    declaration: &WalletMemberDeclaration,
    target_identifier: WalletIdentifier,
    active_session: WalletSessionBinding,
) -> Result<PinnedActiveSession, String> {
    let session_form = active_session.form_descriptor();
    if session_form.wallet_identifier() != target_identifier {
        return Err(format!(
            "active_session form {} belongs to wallet member {} rather than target member {}",
            session_form.name(),
            session_form.wallet_identifier().name(),
            target_identifier.name(),
        ));
    }
    if !declaration.accepted_session_forms().contains(&session_form) {
        return Err(format!(
            "active_session form {} is not accepted by declaration for member {}",
            session_form.name(),
            target_identifier.name(),
        ));
    }
    let view = active_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: session_form,
        })
        .map_err(|err| {
            format!(
                "active_session form {} failed decode_receipt: {err}",
                session_form.name(),
            )
        })?;
    if !declaration
        .access_scope()
        .admits_chain(&view.active_chain_id)
    {
        return Err(format!(
            "active_session chain in namespace {} is outside declaration access_scope for member {}",
            view.active_chain_id.namespace().name(),
            target_identifier.name(),
        ));
    }
    if !declaration
        .access_scope()
        .admits_account(&view.active_account)
    {
        return Err(format!(
            "active_session account in namespace {} is outside declaration access_scope for member {}",
            view.active_account.chain_id().namespace().name(),
            target_identifier.name(),
        ));
    }
    if !declaration
        .supported_signing_schemes()
        .contains(&view.signer_scheme)
    {
        return Err(format!(
            "active_session signer scheme {} is not in supported_signing_schemes for member {}",
            view.signer_scheme.name(),
            target_identifier.name(),
        ));
    }
    let allowed_actions: BTreeSet<IntentActionKind> = declaration
        .access_scope()
        .allowed_actions()
        .iter()
        .copied()
        .filter(|&action_kind| {
            view.signing_protocol
                .admits_signer_scheme(view.signer_scheme, action_kind)
        })
        .collect();
    if allowed_actions.is_empty() {
        return Err(format!(
            "declaration allowed_actions has no action admitting protocol {} with signer scheme {}",
            view.signing_protocol.name(),
            view.signer_scheme.name(),
        ));
    }
    let expected_principal_form = view.signing_protocol.principal_form();
    let allowed_contracts: BTreeSet<PrincipalId> = declaration
        .access_scope()
        .allowed_contracts()
        .iter()
        .filter(|contract| contract.form_descriptor() == expected_principal_form)
        .cloned()
        .collect();
    if allowed_contracts.is_empty() {
        return Err(format!(
            "declaration allowed_contracts has no contract matching principal form {} for protocol {}",
            expected_principal_form.name(),
            view.signing_protocol.name(),
        ));
    }
    Ok(PinnedActiveSession {
        session_binding: active_session,
        session_form,
        view,
        allowed_actions,
        allowed_contracts,
    })
}

pub(super) fn build_pinned_plan_params(
    pinned: &PinnedActiveSession,
    operation: WalletOperationKind,
    presence_ticket_policy: WalletPresenceTicketPolicy,
    session_auth_policy: WalletSessionAuthPolicy,
    call_bounds: WalletCallBounds,
) -> Result<WalletStagePlanParams, String> {
    let namespace = pinned.session_form.caip2_namespace();
    let pq_anchor_requirement = if pinned
        .allowed_actions
        .contains(&IntentActionKind::RotatePqKeyCommitment)
    {
        WalletPqAnchorRequirement::RotationGuardedMlDsa87
    } else if namespace == Caip2ChainNamespace::ChainPq {
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
    } else {
        WalletPqAnchorRequirement::NotRequired
    };
    let expected_signing_request_form = match operation {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => {
            Some(pinned.session_form.compatible_signing_request_form())
        }
    };
    WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation,
        target_chain_id: pinned.view.active_chain_id.clone(),
        expected_signing_protocol: pinned.view.signing_protocol,
        expected_session_form: pinned.session_form,
        expected_signing_request_form,
        expected_signer_account: pinned.view.active_account.clone(),
        allowed_target_contracts: pinned.allowed_contracts.clone(),
        allowed_actions: pinned.allowed_actions.clone(),
        allowed_signing_schemes: BTreeSet::from([pinned.view.signer_scheme]),
        pq_anchor_requirement,
        presence_ticket_policy,
        session_auth_policy,
        call_bounds,
    })
    .map_err(|err| format!("pinned stage plan construction failed: {err}"))
}

pub(super) fn select_pinned_action_and_contract(
    pinned: &PinnedActiveSession,
    case_index: u32,
) -> Result<(IntentActionKind, PrincipalId), String> {
    let actions: Vec<IntentActionKind> = pinned.allowed_actions.iter().copied().collect();
    let contracts: Vec<&PrincipalId> = pinned.allowed_contracts.iter().collect();
    let idx = usize::try_from(case_index).unwrap_or(0_usize);
    let action = actions
        .get(idx.checked_rem(actions.len()).unwrap_or(0_usize))
        .copied()
        .ok_or_else(|| "pinned allowed_actions unexpectedly empty".to_owned())?;
    let contract = contracts
        .get(idx.checked_rem(contracts.len()).unwrap_or(0_usize))
        .map(|c| (*c).clone())
        .ok_or_else(|| "pinned allowed_contracts unexpectedly empty".to_owned())?;
    Ok((action, contract))
}

pub(super) fn build_aligned_handshake_commitment(
    form_descriptor: HandshakeKeyCommitmentFormDescriptor,
    scheme: SignatureSchemeId,
    commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<HandshakeKeyCommitment, String> {
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor,
        view: HandshakeKeyCommitmentView {
            scheme_id: scheme,
            commitment,
        },
    })
    .map_err(|err| format!("aligned handshake commitment construction failed: {err}"))
}
