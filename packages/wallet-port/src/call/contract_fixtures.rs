//! Shared `test-support` fixture materializers and declaration-scoped product synthesis helpers for [`super::contract_producer`] and [`super::contract_consumer`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    HandshakeKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    arb_handshake_key_commitment_for_form, arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    BaseEip712SigningRequestView, Caip10AccountId, Caip10AccountIdNarrowing,
    ChainPqSigningRequestView, WalletCallBounds, WalletCustodyIsolationPosture,
    WalletMemberDeclaration, WalletOperationKind, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionBinding,
    WalletSessionBindingConstructorParams, WalletSessionBindingReceiptParams,
    WalletSessionBindingView, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletSigningRequest, WalletSigningRequestConstructorParams,
    WalletSigningRequestFormDescriptor, WalletSigningRequestReceiptParams,
    WalletSigningRequestView, WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
    arb_wallet_session_binding_for_form, arb_wallet_signing_request_for_form,
};

use super::contract_types::draw_seeded_sample;
use super::interface_contract::{WalletConsumerSecretFixture, WalletConsumerTicketFixture};

pub(super) type ScopedPlanSelection = (
    WalletStagePlanParams,
    Caip10AccountId,
    PrincipalId,
    IntentActionKind,
    SignatureSchemeId,
);

pub(super) fn materialize_presence_ticket_bytes(bytes: &[u8]) -> Result<SingleUseWrapper, String> {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .map_err(|err| format!("presence ticket materialization failed: {err}"))
}

pub(super) fn materialize_session_auth_bytes(bytes: &[u8]) -> Result<SecretWrapper, String> {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: bytes.len(),
        },
        secret_bytes: bytes.to_vec(),
    })
    .map_err(|err| format!("session auth secret materialization failed: {err}"))
}

pub(super) fn materialize_ticket_fixture(
    fixture: &WalletConsumerTicketFixture,
) -> Result<SingleUseWrapper, String> {
    let material = match fixture.form_descriptor {
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseMaterial::Public(fixture.payload_bytes.clone())
        }
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: fixture.payload_bytes.clone(),
            })
            .map_err(|err| format!("secret single-use fixture construction failed: {err}"))?;
            SingleUseMaterial::Secret(secret)
        }
    };
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: fixture.form_descriptor,
        material,
    })
    .map_err(|err| format!("single-use fixture construction failed: {err}"))
}

pub(super) fn materialize_secret_fixture(
    fixture: &WalletConsumerSecretFixture,
) -> Result<SecretWrapper, String> {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: fixture.form_descriptor,
        secret_bytes: fixture.secret_bytes.clone(),
    })
    .map_err(|err| format!("secret fixture construction failed: {err}"))
}

pub(super) fn select_scoped_account(
    declaration: &WalletMemberDeclaration,
    namespace: Caip2ChainNamespace,
) -> Result<Caip10AccountId, String> {
    declaration
        .access_scope()
        .allowed_accounts()
        .iter()
        .find(|acct| acct.chain_id().namespace() == namespace)
        .cloned()
        .ok_or_else(|| {
            format!(
                "declaration lacks allowed CAIP-10 account for namespace {}",
                namespace.name()
            )
        })
}

pub(super) fn select_scoped_contract(
    declaration: &WalletMemberDeclaration,
    protocol: WalletSigningProtocol,
) -> Result<PrincipalId, String> {
    let expected_form = protocol.principal_form();
    declaration
        .access_scope()
        .allowed_contracts()
        .iter()
        .find(|contract| contract.form_descriptor() == expected_form)
        .cloned()
        .ok_or_else(|| {
            format!(
                "declaration lacks allowed contract principal for form {}",
                expected_form.name()
            )
        })
}

pub(super) fn select_scoped_action_and_scheme(
    declaration: &WalletMemberDeclaration,
    protocol: WalletSigningProtocol,
) -> Result<(IntentActionKind, SignatureSchemeId), String> {
    let preferred_scheme = match protocol {
        WalletSigningProtocol::ChainPqCtSignIntent => SignatureSchemeId::MlDsa87,
        WalletSigningProtocol::Eip712TypedDataV4 => {
            if declaration
                .supported_signing_schemes()
                .contains(&SignatureSchemeId::Secp256k1)
            {
                SignatureSchemeId::Secp256k1
            } else {
                declaration
                    .supported_signing_schemes()
                    .iter()
                    .next()
                    .copied()
                    .ok_or_else(|| "declaration has no supported signing schemes".to_owned())?
            }
        }
    };
    for &action in declaration.access_scope().allowed_actions() {
        if protocol.admits_signer_scheme(preferred_scheme, action) {
            return Ok((action, preferred_scheme));
        }
    }
    for &action in declaration.access_scope().allowed_actions() {
        for &scheme in declaration.supported_signing_schemes() {
            if protocol.admits_signer_scheme(scheme, action) {
                return Ok((action, scheme));
            }
        }
    }
    Err(format!(
        "declaration has no compatible (action, scheme) pair for protocol {}",
        protocol.name()
    ))
}

pub(super) fn build_scoped_plan_params(
    declaration: &WalletMemberDeclaration,
    session_form: WalletSessionFormDescriptor,
    operation: WalletOperationKind,
    presence_ticket_policy: WalletPresenceTicketPolicy,
    session_auth_policy: WalletSessionAuthPolicy,
    call_bounds: WalletCallBounds,
) -> Result<ScopedPlanSelection, String> {
    let namespace = session_form.caip2_namespace();
    let protocol = session_form.signing_protocol();
    let account = select_scoped_account(declaration, namespace)?;
    let contract = select_scoped_contract(declaration, protocol)?;
    let (action, scheme) = select_scoped_action_and_scheme(declaration, protocol)?;
    let pq_anchor_requirement = if action == IntentActionKind::RotatePqKeyCommitment {
        WalletPqAnchorRequirement::RotationGuardedMlDsa87
    } else if namespace == Caip2ChainNamespace::ChainPq {
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
    } else {
        WalletPqAnchorRequirement::NotRequired
    };
    let expected_signing_request_form = match operation {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => {
            Some(session_form.compatible_signing_request_form())
        }
    };
    let plan_params = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation,
        target_chain_id: account.chain_id().clone(),
        expected_signing_protocol: protocol,
        expected_session_form: session_form,
        expected_signing_request_form,
        expected_signer_account: account.clone(),
        allowed_target_contracts: BTreeSet::from([contract.clone()]),
        allowed_actions: BTreeSet::from([action]),
        allowed_signing_schemes: BTreeSet::from([scheme]),
        pq_anchor_requirement,
        presence_ticket_policy,
        session_auth_policy,
        call_bounds,
    })
    .map_err(|err| format!("scoped stage plan construction failed: {err}"))?;
    Ok((plan_params, account, contract, action, scheme))
}

pub(super) fn synthesize_scoped_session(
    seed: [u8; 32],
    session_form: WalletSessionFormDescriptor,
    account: &Caip10AccountId,
    scheme: SignatureSchemeId,
) -> Result<(WalletSessionBinding, [u8; BYTES64_IDENTIFIER_BYTES]), String> {
    let strategy = arb_wallet_session_binding_for_form(session_form);
    let sampled = draw_seeded_sample(seed, &strategy)?;
    let decoded = sampled
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: session_form,
        })
        .map_err(|err| format!("sampled session binding failed decode_receipt: {err}"))?;
    let signer_key_commitment = decoded.signer_key_commitment;
    let session_binding = WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
        form_descriptor: session_form,
        view: WalletSessionBindingView {
            wallet_identifier: session_form.wallet_identifier(),
            active_chain_id: account.chain_id().clone(),
            active_account: account.clone(),
            signing_protocol: session_form.signing_protocol(),
            signer_scheme: scheme,
            signer_key_commitment,
            isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
        },
    })
    .map_err(|err| format!("scoped session binding construction failed: {err}"))?;
    Ok((session_binding, signer_key_commitment))
}

pub(super) fn synthesize_scoped_signing_request(
    seed: [u8; 32],
    request_form: WalletSigningRequestFormDescriptor,
    account: &Caip10AccountId,
    contract: &PrincipalId,
    action: IntentActionKind,
    scheme: SignatureSchemeId,
    signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<WalletSigningRequest, String> {
    let strategy = arb_wallet_signing_request_for_form(request_form);
    let sampled = draw_seeded_sample(seed, &strategy)?;
    let decoded = sampled
        .decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: request_form,
        })
        .map_err(|err| format!("sampled signing request failed decode_receipt: {err}"))?;
    let contract_view = contract
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: contract.form_descriptor(),
        })
        .map_err(|err| format!("allowed contract failed decode_receipt: {err}"))?;
    let aligned_view = match (decoded, account.clone().into_narrowing(), contract_view) {
        (
            WalletSigningRequestView::BaseEip712(mut v),
            Caip10AccountIdNarrowing::Eip155(evm_account),
            PrincipalIdView::EvmBytes20(evm_contract),
        ) => {
            v.chain_id = evm_account.chain_id().clone();
            v.expected_signer_account = evm_account;
            v.target_contract = evm_contract.bytes;
            v.action_kind = action;
            v.expected_signer_scheme = scheme;
            v.expected_signer_key_commitment = signer_key_commitment;
            WalletSigningRequestView::BaseEip712(BaseEip712SigningRequestView { ..v })
        }
        (
            WalletSigningRequestView::ChainPqSignIntent(mut v),
            Caip10AccountIdNarrowing::ChainPq(pq_account),
            PrincipalIdView::ProtocolBytes64(pq_contract),
        ) => {
            v.chain_id = pq_account.chain_id().clone();
            v.expected_signer_account = pq_account;
            v.target_contract = pq_contract.bytes;
            v.action_kind = action;
            v.expected_signer_scheme = scheme;
            v.expected_signer_key_commitment = signer_key_commitment;
            WalletSigningRequestView::ChainPqSignIntent(ChainPqSigningRequestView { ..v })
        }
        (
            WalletSigningRequestView::BaseEip712(_),
            Caip10AccountIdNarrowing::Eip155(_),
            PrincipalIdView::ProtocolBytes64(_),
        )
        | (
            WalletSigningRequestView::BaseEip712(_),
            Caip10AccountIdNarrowing::ChainPq(_),
            PrincipalIdView::EvmBytes20(_) | PrincipalIdView::ProtocolBytes64(_),
        )
        | (
            WalletSigningRequestView::ChainPqSignIntent(_),
            Caip10AccountIdNarrowing::Eip155(_),
            PrincipalIdView::EvmBytes20(_) | PrincipalIdView::ProtocolBytes64(_),
        )
        | (
            WalletSigningRequestView::ChainPqSignIntent(_),
            Caip10AccountIdNarrowing::ChainPq(_),
            PrincipalIdView::EvmBytes20(_),
        ) => {
            return Err(
                "mismatched namespace between signing request, account, and contract".to_owned(),
            );
        }
    };
    WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
        form_descriptor: request_form,
        view: aligned_view,
    })
    .map_err(|err| format!("scoped signing request construction failed: {err}"))
}

pub(super) fn synthesize_scoped_handshake_commitment(
    seed: [u8; 32],
    form_descriptor: HandshakeKeyCommitmentFormDescriptor,
    scheme: SignatureSchemeId,
    aligned_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
) -> Result<Option<HandshakeKeyCommitment>, String> {
    if !form_descriptor.admits_scheme(scheme) {
        return Ok(None);
    }
    let strategy = arb_handshake_key_commitment_for_form(form_descriptor);
    let sampled = draw_seeded_sample(seed, &strategy)?;
    let decoded = sampled
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: form_descriptor,
        })
        .map_err(|err| format!("sampled handshake commitment failed decode_receipt: {err}"))?;
    let commitment = aligned_commitment.unwrap_or(decoded.commitment);
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor,
        view: HandshakeKeyCommitmentView {
            scheme_id: scheme,
            commitment,
        },
    })
    .map(Some)
    .map_err(|err| format!("scoped handshake commitment construction failed: {err}"))
}

pub(super) fn synthesize_scoped_pq_anchor(
    seed: [u8; 32],
    form_descriptor: PqKeyCommitmentFormDescriptor,
) -> Result<PqKeyCommitment, String> {
    let strategy = arb_pq_key_commitment_for_form(form_descriptor);
    draw_seeded_sample(seed, &strategy)
}
