//! Shared `#[cfg(test)]` fixture builders for canonical declarations, plans, and signing requests in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams,
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind, IntentNonce,
    IntentNonceConstructorParams, SignedIntentFormDescriptor, SignedIntentProduct,
    arb_malformed_signed_intent_product,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use crate::declaration::{
    BaseEip712SigningRequestView, CanonicalWalletDeclarationParams,
    CanonicalWalletNamespaceProfile, ChainPqCaip10AccountId,
    ChainPqCaip10AccountIdConstructorParams, ChainPqSigningRequestView, Eip155Caip10AccountId,
    Eip155Caip10AccountIdConstructorParams, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
    VerifiedChainPqCallBounds, VerifiedChainPqCallBoundsConstructorParams,
    VerifiedChainPqContractSet, VerifiedChainPqContractSetConstructorParams,
    VerifiedDualChainContractSet, VerifiedDualChainContractSetConstructorParams,
    VerifiedEvmContractSet, VerifiedEvmContractSetConstructorParams, WalletCallBounds,
    WalletCallBoundsConstructorParams, WalletMemberDeclaration, WalletOperationKind,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionFormDescriptor, WalletSigningProtocol, WalletSigningRequest,
    WalletSigningRequestConstructorParams, WalletSigningRequestFormDescriptor,
    WalletSigningRequestView, WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
};

use super::interface::{WalletCallDeps, WalletRegisteredMember};
use super::test_harness::{TestPortBehavior, TestWalletPort};

pub(super) fn sign_from_request_view(
    request_view: &WalletSigningRequestView,
    alter_nonce: bool,
) -> Result<
    protocol_products::intent_and_voucher_forms::SignedIntentProduct,
    crate::declaration::WalletDeclarationError,
> {
    let sig_len = protocol_products::intent_and_voucher_forms::signature_byte_bounds_for_scheme(
        request_view.expected_signer_scheme(),
    )
    .min_bytes;
    if !alter_nonce {
        return request_view.assemble_signed_intent(
            crate::declaration::AssembleSignedIntentParams {
                signature_bytes: vec![0x7B_u8; sig_len],
            },
        );
    }
    let mutated_counter = request_view.intent_nonce().counter().wrapping_add(1);
    let mutated_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: mutated_counter,
    })
    .map_err(crate::declaration::WalletDeclarationError::IntentAndVoucherForms)?;
    let mutated_view = match request_view {
        WalletSigningRequestView::BaseEip712(v) => {
            let mut copy = v.clone();
            copy.intent_nonce = mutated_nonce;
            WalletSigningRequestView::BaseEip712(copy)
        }
        WalletSigningRequestView::ChainPqSignIntent(v) => {
            let mut copy = v.clone();
            copy.intent_nonce = mutated_nonce;
            WalletSigningRequestView::ChainPqSignIntent(copy)
        }
    };
    mutated_view.assemble_signed_intent(crate::declaration::AssembleSignedIntentParams {
        signature_bytes: vec![0x7B_u8; sig_len],
    })
}

pub(super) fn corrupt_signed_intent_for_form(
    form: SignedIntentFormDescriptor,
) -> SignedIntentProduct {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strategy = arb_malformed_signed_intent_product(form);
    proptest::strategy::Strategy::new_tree(&strategy, &mut runner)
        .expect("malformed signed intent tree builds")
        .current()
}

pub(super) fn build_output_session(
    behavior: TestPortBehavior,
    input_session: crate::declaration::WalletSessionBinding,
    expected_form: WalletSessionFormDescriptor,
) -> crate::declaration::WalletSessionBinding {
    if matches!(behavior, TestPortBehavior::EmitWrongSessionForm) {
        let wrong_form = match input_session.form_descriptor() {
            WalletSessionFormDescriptor::Eip1193BaseEip712 => {
                WalletSessionFormDescriptor::WalletConnectBaseEip712
            }
            WalletSessionFormDescriptor::WalletConnectBaseEip712 => {
                WalletSessionFormDescriptor::WalletConnectChainPqSignIntent
            }
            WalletSessionFormDescriptor::WalletConnectChainPqSignIntent => {
                WalletSessionFormDescriptor::WalletConnectBaseEip712
            }
        };
        crate::declaration::build_wallet_session_binding(
            crate::declaration::WalletSessionBindingConstructorParamsOverrides {
                form_descriptor: Some(wrong_form),
                view: None,
            },
        )
    } else if matches!(behavior, TestPortBehavior::EmitCorruptSessionReceipt) {
        crate::declaration::build_malformed_wallet_session_binding(
            crate::declaration::MalformedWalletSessionBindingParamsOverrides {
                form_descriptor: Some(input_session.form_descriptor()),
                raw_bytes: Some(vec![0_u8; 4]),
            },
        )
    } else if matches!(behavior, TestPortBehavior::AcceptMalformedWithoutDecoding) {
        crate::declaration::build_wallet_session_binding(
            crate::declaration::WalletSessionBindingConstructorParamsOverrides {
                form_descriptor: Some(expected_form),
                view: None,
            },
        )
    } else {
        input_session
    }
}

pub(super) fn canonical_eip1193_declaration(
    session_auth_policy: WalletSessionAuthPolicy,
) -> WalletMemberDeclaration {
    let chain_id =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })
            .expect("valid Base chain ID");
    let primary_account = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
        chain_id,
        address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
    })
    .expect("valid Base account");
    let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid EVM contract");
    let contracts = VerifiedEvmContractSet::try_new(VerifiedEvmContractSetConstructorParams {
        contracts: BTreeSet::from([contract]),
    })
    .expect("valid EVM contract set");
    let call_bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
        signing_deadline_millis: 30_000,
        max_rpc_response_bytes: 16_384,
        max_transient_retries: 2,
        initial_backoff_millis: Some(250),
        max_backoff_millis: Some(2_000),
    })
    .expect("valid call bounds");
    WalletMemberDeclaration::from_profile(CanonicalWalletDeclarationParams {
        profile: CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
            primary_account,
            contracts,
            call_bounds,
        },
        primary_action: IntentActionKind::Lock,
        additional_actions: BTreeSet::from([IntentActionKind::Deliver]),
        session_auth_policy,
        declared_inner_families: BTreeSet::new(),
    })
}

pub(super) fn canonical_walletconnect_chain_pq_declaration(
    session_auth_policy: WalletSessionAuthPolicy,
) -> WalletMemberDeclaration {
    let chain_id =
        ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams { chain_id: 512_001 })
            .expect("valid Chain_PQ chain ID");
    let primary_account =
        ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
            chain_id,
            address_bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
        })
        .expect("valid Chain_PQ account");
    let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid Chain_PQ contract");
    let contracts =
        VerifiedChainPqContractSet::try_new(VerifiedChainPqContractSetConstructorParams {
            contracts: BTreeSet::from([contract]),
        })
        .expect("valid Chain_PQ contract set");
    let call_bounds =
        VerifiedChainPqCallBounds::try_new(VerifiedChainPqCallBoundsConstructorParams {
            call_bounds: WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
                signing_deadline_millis: 30_000,
                max_rpc_response_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
                max_transient_retries: 2,
                initial_backoff_millis: Some(250),
                max_backoff_millis: Some(2_000),
            })
            .expect("valid Chain_PQ call bounds"),
        })
        .expect("valid verified Chain_PQ call bounds");
    WalletMemberDeclaration::from_profile(CanonicalWalletDeclarationParams {
        profile: CanonicalWalletNamespaceProfile::WalletConnectChainPqOnly {
            primary_account,
            contracts,
            call_bounds,
        },
        primary_action: IntentActionKind::Lock,
        additional_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
        session_auth_policy,
        declared_inner_families: BTreeSet::new(),
    })
}

pub(super) fn canonical_walletconnect_dual_chain_declaration() -> WalletMemberDeclaration {
    let base_chain =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })
            .expect("valid Base chain ID");
    let base_account = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
        chain_id: base_chain,
        address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
    })
    .expect("valid Base account");
    let pq_chain =
        ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams { chain_id: 512_001 })
            .expect("valid Chain_PQ chain ID");
    let chain_pq_account =
        ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
            chain_id: pq_chain,
            address_bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
        })
        .expect("valid Chain_PQ account");
    let base_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid Base contract");
    let pq_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid Chain_PQ contract");
    let contracts =
        VerifiedDualChainContractSet::try_new(VerifiedDualChainContractSetConstructorParams {
            base_contracts: BTreeSet::from([base_contract]),
            chain_pq_contracts: BTreeSet::from([pq_contract]),
        })
        .expect("valid dual-chain contracts");
    let call_bounds =
        VerifiedChainPqCallBounds::try_new(VerifiedChainPqCallBoundsConstructorParams {
            call_bounds: WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
                signing_deadline_millis: 45_000,
                max_rpc_response_bytes: 32_768,
                max_transient_retries: 2,
                initial_backoff_millis: Some(200),
                max_backoff_millis: Some(2_000),
            })
            .expect("valid dual-chain bounds"),
        })
        .expect("valid verified dual-chain bounds");
    WalletMemberDeclaration::from_profile(CanonicalWalletDeclarationParams {
        profile: CanonicalWalletNamespaceProfile::WalletConnectDualChain {
            base_account: Box::new(base_account),
            chain_pq_account: Box::new(chain_pq_account),
            contracts,
            call_bounds,
        },
        primary_action: IntentActionKind::Lock,
        additional_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
        session_auth_policy: WalletSessionAuthPolicy::MemoryOnlyVerificationToken,
        declared_inner_families: BTreeSet::new(),
    })
}

pub(super) fn single_member_deps(
    declaration: WalletMemberDeclaration,
    behavior: TestPortBehavior,
) -> WalletCallDeps {
    let id = declaration.member_id();
    let port = TestWalletPort::handle(id, behavior);
    WalletCallDeps {
        members: BTreeMap::from([(id, WalletRegisteredMember { declaration, port })]),
    }
}

pub(super) fn plan_for_chain_pq_sign(
    declaration: &WalletMemberDeclaration,
    presence_ticket_policy: WalletPresenceTicketPolicy,
) -> WalletStagePlanParams {
    let account = declaration
        .access_scope()
        .allowed_accounts()
        .iter()
        .find(|a| a.chain_id().namespace() == Caip2ChainNamespace::ChainPq)
        .expect("Chain_PQ account present")
        .clone();
    let contract = declaration
        .access_scope()
        .allowed_contracts()
        .iter()
        .find(|c| c.form_descriptor() == PrincipalIdFormDescriptor::ProtocolBytes64)
        .expect("Chain_PQ contract present")
        .clone();
    WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation: WalletOperationKind::SignExplicitNonceIntent,
        target_chain_id: account.chain_id().clone(),
        expected_signing_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
        expected_session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        expected_signing_request_form: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
        expected_signer_account: account,
        allowed_target_contracts: BTreeSet::from([contract]),
        allowed_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
        allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::MlDsa87]),
        pq_anchor_requirement: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
        presence_ticket_policy,
        session_auth_policy: declaration.session_auth_policy(),
        call_bounds: declaration.call_bounds(),
    })
    .expect("valid Chain_PQ plan")
}

pub(super) fn signing_request_for_base(nonce_counter: u64) -> WalletSigningRequest {
    let chain_id =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })
            .expect("valid Base chain ID");
    let signer_account = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
        chain_id: chain_id.clone(),
        address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
    })
    .expect("valid Base account");
    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: nonce_counter,
    })
    .expect("valid intent nonce");
    WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
        form_descriptor: WalletSigningRequestFormDescriptor::BaseEip712,
        view: WalletSigningRequestView::BaseEip712(BaseEip712SigningRequestView {
            chain_id,
            target_contract: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
            acting_identity: [0x23_u8; EVM_PRINCIPAL_ID_BYTES],
            expected_signer_account: signer_account,
            action_kind: IntentActionKind::Lock,
            intent_nonce,
            expires_at_unix_seconds: 1_900_000_600,
            eip712_domain_separator: [0x33_u8; 32],
            eip712_struct_hash: [0x44_u8; 32],
            call_payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
            expected_signer_scheme: SignatureSchemeId::Secp256k1,
            expected_signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid Base signing request")
}

pub(super) fn signing_request_for_chain_pq(nonce_counter: u64) -> WalletSigningRequest {
    let chain_id =
        ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams { chain_id: 512_001 })
            .expect("valid Chain_PQ chain ID");
    let signer_account = ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
        chain_id: chain_id.clone(),
        address_bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
    })
    .expect("valid Chain_PQ account");
    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: nonce_counter,
    })
    .expect("valid intent nonce");
    WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
        form_descriptor: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
        view: WalletSigningRequestView::ChainPqSignIntent(ChainPqSigningRequestView {
            chain_id,
            target_contract: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
            acting_identity: [0x23_u8; BYTES64_IDENTIFIER_BYTES],
            expected_signer_account: signer_account,
            action_kind: IntentActionKind::RotatePqKeyCommitment,
            intent_nonce,
            expires_at_unix_seconds: 1_900_000_900,
            unsigned_intent_digest: [0x67_u8; BYTES64_IDENTIFIER_BYTES],
            call_payload: vec![0xCA, 0xFE, 0xBA, 0xBE],
            expected_signer_scheme: SignatureSchemeId::MlDsa87,
            expected_signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid Chain_PQ signing request")
}
