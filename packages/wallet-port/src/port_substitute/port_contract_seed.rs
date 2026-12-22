//! Synchronous seeded port-contract sample materialization ahead of `.await` points for [`super::port_contract`].

use std::collections::BTreeSet;

use proptest::prelude::BoxedStrategy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams,
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    BaseEip712SigningRequestView, Caip10AccountId, Caip10AccountIdNarrowing,
    ChainPqCaip10AccountId, ChainPqCaip10AccountIdConstructorParams, ChainPqSigningRequestView,
    Eip155Caip10AccountId, Eip155Caip10AccountIdConstructorParams,
    MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, WalletCallBounds, WalletCallBoundsConstructorParams,
    WalletExecutionContext, WalletIdentifier, WalletMemberDeclaration, WalletOperationKind,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionBinding, WalletSessionBindingView, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequest, WalletSigningRequestConstructorParams,
    WalletSigningRequestFormDescriptor, WalletSigningRequestReceiptParams,
    WalletSigningRequestView, WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
    arb_malformed_wallet_session_binding_for_form, arb_malformed_wallet_signing_request_for_form,
    arb_wallet_session_binding_for_form, arb_wallet_signing_request_for_form,
    build_wallet_execution_context,
};

use super::interface::WalletPortContractCheck;
use super::interface_contract::{WalletPortContractError, WalletPortRegressionCase};

pub(super) struct ValidatedActiveSession {
    pub(super) session_binding: WalletSessionBinding,
    pub(super) session_form: WalletSessionFormDescriptor,
    pub(super) view: WalletSessionBindingView,
    pub(super) allowed_actions: BTreeSet<IntentActionKind>,
    pub(super) allowed_contracts: BTreeSet<PrincipalId>,
}

pub(super) struct PreparedPortCase {
    pub(super) check: WalletPortContractCheck,
    pub(super) execution_context: WalletExecutionContext,
    pub(super) plan_params: WalletStagePlanParams,
    pub(super) session_binding: WalletSessionBinding,
    pub(super) signing_request: Option<WalletSigningRequest>,
    pub(super) signer_key_commitment: Option<HandshakeKeyCommitment>,
    pub(super) pq_rotation_anchor: Option<PqKeyCommitment>,
    pub(super) presence_ticket_bytes: Option<Vec<u8>>,
    pub(super) session_auth_bytes: Option<Vec<u8>>,
    pub(super) forbidden_custody_secret: bool,
}

impl PreparedPortCase {
    pub(super) fn from_regression(regression: &WalletPortRegressionCase) -> Self {
        Self {
            check: regression.check,
            execution_context: regression.execution_context,
            plan_params: regression.plan_params.clone(),
            session_binding: regression.session_binding.clone(),
            signing_request: regression.signing_request.clone(),
            signer_key_commitment: regression.signer_key_commitment.clone(),
            pq_rotation_anchor: regression.pq_rotation_anchor.clone(),
            presence_ticket_bytes: regression.presence_ticket_bytes.clone(),
            session_auth_bytes: regression.session_auth_bytes.clone(),
            forbidden_custody_secret: regression.check
                == WalletPortContractCheck::SigningOnlySecretIsolation
                && regression.session_auth_bytes.is_some(),
        }
    }
}

fn derive_seed(base_seed: [u8; 32], domain_tag: u8, index: u32) -> [u8; 32] {
    let mut seed = base_seed;
    let idx = index.to_be_bytes();
    seed[0] ^= domain_tag;
    seed[1] ^= idx[0];
    seed[2] ^= idx[1];
    seed[3] ^= idx[2];
    seed[4] ^= idx[3];
    seed
}

fn draw_sample<T: std::fmt::Debug>(
    seed: [u8; 32],
    strategy: &BoxedStrategy<T>,
) -> Result<T, String> {
    let config = Config {
        cases: 1,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    let tree = strategy
        .new_tree(&mut runner)
        .map_err(|reason| format!("proptest tree generation failed: {reason}"))?;
    Ok(tree.current())
}

fn build_active_plan_params(
    declaration: &WalletMemberDeclaration,
    active: &ValidatedActiveSession,
    operation: WalletOperationKind,
) -> Result<WalletStagePlanParams, String> {
    let namespace = active.session_form.caip2_namespace();
    let pq_anchor_requirement = if active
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
            Some(active.session_form.compatible_signing_request_form())
        }
    };
    WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation,
        target_chain_id: active.view.active_chain_id.clone(),
        expected_signing_protocol: active.view.signing_protocol,
        expected_session_form: active.session_form,
        expected_signing_request_form,
        expected_signer_account: active.view.active_account.clone(),
        allowed_target_contracts: active.allowed_contracts.clone(),
        allowed_actions: active.allowed_actions.clone(),
        allowed_signing_schemes: BTreeSet::from([active.view.signer_scheme]),
        pq_anchor_requirement,
        presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        session_auth_policy: declaration.session_auth_policy(),
        call_bounds: declaration.call_bounds(),
    })
    .map_err(|err| format!("active stage plan construction failed: {err}"))
}

fn select_action_and_contract(
    active: &ValidatedActiveSession,
    index: u32,
) -> Result<(IntentActionKind, PrincipalId), String> {
    let actions: Vec<IntentActionKind> = active.allowed_actions.iter().copied().collect();
    let contracts: Vec<&PrincipalId> = active.allowed_contracts.iter().collect();
    let idx = usize::try_from(index).unwrap_or(0_usize);
    let action = actions
        .get(idx.checked_rem(actions.len()).unwrap_or(0_usize))
        .copied()
        .ok_or_else(|| "allowed_actions unexpectedly empty".to_owned())?;
    let contract = contracts
        .get(idx.checked_rem(contracts.len()).unwrap_or(0_usize))
        .map(|c| (*c).clone())
        .ok_or_else(|| "allowed_contracts unexpectedly empty".to_owned())?;
    Ok((action, contract))
}

fn synthesize_aligned_signing_request(
    seed: [u8; 32],
    request_form: WalletSigningRequestFormDescriptor,
    account: &Caip10AccountId,
    contract: &PrincipalId,
    action: IntentActionKind,
    scheme: SignatureSchemeId,
    signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<WalletSigningRequest, String> {
    let sampled = draw_sample(seed, &arb_wallet_signing_request_for_form(request_form))?;
    let decoded = sampled
        .decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: request_form,
        })
        .map_err(|err| format!("sampled signing request decode failed: {err}"))?;
    let contract_view = contract
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: contract.form_descriptor(),
        })
        .map_err(|err| format!("allowed contract decode failed: {err}"))?;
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
    .map_err(|err| format!("aligned signing request construction failed: {err}"))
}

fn synthesize_pq_anchor_for_plan(
    declaration: &WalletMemberDeclaration,
    plan_params: &WalletStagePlanParams,
    seed: [u8; 32],
) -> Result<Option<PqKeyCommitment>, String> {
    match plan_params.pq_anchor_requirement() {
        WalletPqAnchorRequirement::NotRequired => Ok(None),
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87 => declaration
            .accepted_pq_anchor_forms()
            .iter()
            .next()
            .copied()
            .map(|form| draw_sample(seed, &arb_pq_key_commitment_for_form(form)))
            .transpose(),
        WalletPqAnchorRequirement::RotationGuardedMlDsa87 => draw_sample(
            seed,
            &arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        )
        .map(Some),
    }
}

fn build_wrong_member_namespace_case(
    identifier: WalletIdentifier,
    seed: [u8; 32],
    ticket_bytes: Vec<u8>,
) -> Result<PreparedPortCase, WalletPortContractError> {
    let check = WalletPortContractCheck::NamespaceAndSchemeScoping;
    let map_err =
        |reason: String| WalletPortContractError::FixtureConstructionFailed { check, reason };
    let (wrong_form, plan_params) = match identifier {
        WalletIdentifier::Eip1193 => {
            let chain_id = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
                chain_id: 512_001,
            })
            .map_err(|e| map_err(e.to_string()))?;
            let account =
                ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
                    chain_id,
                    address_bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                })
                .map_err(|e| map_err(e.to_string()))?
                .into_caip10_account_id();
            let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
                }),
            })
            .map_err(|e| map_err(e.to_string()))?;
            let bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
                signing_deadline_millis: 30_000,
                max_rpc_response_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
                max_transient_retries: 1,
                initial_backoff_millis: Some(250),
                max_backoff_millis: Some(1_000),
            })
            .map_err(|e| map_err(e.to_string()))?;
            let plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
                operation: WalletOperationKind::InspectActiveSession,
                target_chain_id: account.chain_id().clone(),
                expected_signing_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
                expected_session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                expected_signing_request_form: None,
                expected_signer_account: account,
                allowed_target_contracts: BTreeSet::from([contract]),
                allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
                allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::MlDsa87]),
                pq_anchor_requirement: WalletPqAnchorRequirement::InitialOrRotatedMlDsa87,
                presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
                call_bounds: bounds,
            })
            .map_err(|e| map_err(e.to_string()))?;
            (
                WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                plan,
            )
        }
        WalletIdentifier::WalletConnect => {
            let chain_id = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
                chain_id: 8_453,
            })
            .map_err(|e| map_err(e.to_string()))?;
            let account = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
                chain_id,
                address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
            })
            .map_err(|e| map_err(e.to_string()))?
            .into_caip10_account_id();
            let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
            .map_err(|e| map_err(e.to_string()))?;
            let bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
                signing_deadline_millis: 30_000,
                max_rpc_response_bytes: 8_192,
                max_transient_retries: 1,
                initial_backoff_millis: Some(250),
                max_backoff_millis: Some(1_000),
            })
            .map_err(|e| map_err(e.to_string()))?;
            let plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
                operation: WalletOperationKind::InspectActiveSession,
                target_chain_id: account.chain_id().clone(),
                expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
                expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
                expected_signing_request_form: None,
                expected_signer_account: account,
                allowed_target_contracts: BTreeSet::from([contract]),
                allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
                allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
                pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
                presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
                call_bounds: bounds,
            })
            .map_err(|e| map_err(e.to_string()))?;
            (WalletSessionFormDescriptor::Eip1193BaseEip712, plan)
        }
    };
    let wrong_session =
        draw_sample(seed, &arb_wallet_session_binding_for_form(wrong_form)).map_err(map_err)?;
    Ok(PreparedPortCase {
        check,
        execution_context: build_wallet_execution_context(Default::default()),
        plan_params,
        session_binding: wrong_session,
        signing_request: None,
        signer_key_commitment: None,
        pq_rotation_anchor: None,
        presence_ticket_bytes: Some(ticket_bytes),
        session_auth_bytes: None,
        forbidden_custody_secret: false,
    })
}

pub(super) fn materialize_seeded_port_cases(
    declaration: &WalletMemberDeclaration,
    identifier: WalletIdentifier,
    active: &ValidatedActiveSession,
    proptest_cases: u32,
    base_seed: [u8; 32],
) -> Result<Vec<PreparedPortCase>, WalletPortContractError> {
    let mut cases = Vec::new();
    let inspect_plan = build_active_plan_params(
        declaration,
        active,
        WalletOperationKind::InspectActiveSession,
    )
    .map_err(
        |reason| WalletPortContractError::FixtureConstructionFailed {
            check: WalletPortContractCheck::ActiveSessionInspection,
            reason,
        },
    )?;
    let sign_plan = build_active_plan_params(
        declaration,
        active,
        WalletOperationKind::SignExplicitNonceIntent,
    )
    .map_err(
        |reason| WalletPortContractError::FixtureConstructionFailed {
            check: WalletPortContractCheck::ExplicitNonceIntentSigning,
            reason,
        },
    )?;

    for idx in 0..proptest_cases {
        let salt = u8::try_from(idx.checked_rem(240_u32).unwrap_or(0_u32))
            .unwrap_or(1_u8)
            .saturating_add(1_u8);
        let ticket_bytes = vec![salt; 16];
        let (action, contract) = select_action_and_contract(active, idx).map_err(|reason| {
            WalletPortContractError::FixtureConstructionFailed {
                check: WalletPortContractCheck::ExplicitNonceIntentSigning,
                reason,
            }
        })?;
        let req_form = active.session_form.compatible_signing_request_form();
        let signing_request = synthesize_aligned_signing_request(
            derive_seed(base_seed, 0x11_u8, idx),
            req_form,
            &active.view.active_account,
            &contract,
            action,
            active.view.signer_scheme,
            active.view.signer_key_commitment,
        )
        .map_err(
            |reason| WalletPortContractError::FixtureConstructionFailed {
                check: WalletPortContractCheck::ExplicitNonceIntentSigning,
                reason,
            },
        )?;
        let pq_anchor = synthesize_pq_anchor_for_plan(
            declaration,
            &sign_plan,
            derive_seed(base_seed, 0x22_u8, idx),
        )
        .map_err(
            |reason| WalletPortContractError::FixtureConstructionFailed {
                check: WalletPortContractCheck::ExplicitNonceIntentSigning,
                reason,
            },
        )?;
        let malformed_session = draw_sample(
            derive_seed(base_seed, 0x44_u8, idx),
            &arb_malformed_wallet_session_binding_for_form(active.session_form),
        )
        .map_err(
            |reason| WalletPortContractError::FixtureConstructionFailed {
                check: WalletPortContractCheck::AccessScopeAndReceiptGate,
                reason,
            },
        )?;
        let malformed_request = draw_sample(
            derive_seed(base_seed, 0x55_u8, idx),
            &arb_malformed_wallet_signing_request_for_form(req_form),
        )
        .map_err(
            |reason| WalletPortContractError::FixtureConstructionFailed {
                check: WalletPortContractCheck::AccessScopeAndReceiptGate,
                reason,
            },
        )?;

        let use_sign = idx.checked_rem(2_u32).unwrap_or(0_u32) == 1_u32;
        let outer_plan = if use_sign {
            sign_plan.clone()
        } else {
            inspect_plan.clone()
        };
        let outer_req = if use_sign {
            Some(signing_request.clone())
        } else {
            None
        };

        let make_case = |check, plan_params, session_binding, signing_request, auth, forbidden| {
            PreparedPortCase {
                check,
                execution_context: build_wallet_execution_context(Default::default()),
                plan_params,
                session_binding,
                signing_request,
                signer_key_commitment: None,
                pq_rotation_anchor: pq_anchor.clone(),
                presence_ticket_bytes: Some(ticket_bytes.clone()),
                session_auth_bytes: auth,
                forbidden_custody_secret: forbidden,
            }
        };

        cases.push(make_case(
            WalletPortContractCheck::ActiveSessionInspection,
            inspect_plan.clone(),
            active.session_binding.clone(),
            None,
            None,
            false,
        ));
        cases.push(make_case(
            WalletPortContractCheck::ExplicitNonceIntentSigning,
            sign_plan.clone(),
            active.session_binding.clone(),
            Some(signing_request),
            None,
            false,
        ));
        cases.push(make_case(
            WalletPortContractCheck::SigningOnlySecretIsolation,
            inspect_plan.clone(),
            active.session_binding.clone(),
            None,
            Some(vec![0x99_u8; 32]),
            true,
        ));
        cases.push(build_wrong_member_namespace_case(
            identifier,
            derive_seed(base_seed, 0x33_u8, idx),
            ticket_bytes.clone(),
        )?);
        cases.push(make_case(
            WalletPortContractCheck::AccessScopeAndReceiptGate,
            inspect_plan.clone(),
            malformed_session,
            None,
            None,
            false,
        ));
        cases.push(make_case(
            WalletPortContractCheck::AccessScopeAndReceiptGate,
            sign_plan.clone(),
            active.session_binding.clone(),
            Some(malformed_request),
            None,
            false,
        ));
        cases.push(make_case(
            WalletPortContractCheck::ChainOrAccountMismatch,
            outer_plan.clone(),
            active.session_binding.clone(),
            outer_req.clone(),
            None,
            false,
        ));
        cases.push(make_case(
            WalletPortContractCheck::UserPromptRejection,
            outer_plan.clone(),
            active.session_binding.clone(),
            outer_req.clone(),
            None,
            false,
        ));
        cases.push(make_case(
            WalletPortContractCheck::PreEffectFaultTicketRecovery,
            outer_plan,
            active.session_binding.clone(),
            outer_req,
            None,
            false,
        ));
    }

    Ok(cases)
}
