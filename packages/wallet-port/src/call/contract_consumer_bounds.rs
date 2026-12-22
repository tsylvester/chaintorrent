//! Synchronous consumer-contract case builder for inputs and plans just outside declared bounds, holder access scope, and cross-slot chain/account parity (`IW-07`, `BS32`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams,
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    Caip10AccountId, Caip10AccountIdNarrowing, ChainPqCaip10AccountId,
    ChainPqCaip10AccountIdConstructorParams, Eip155Caip10AccountId,
    Eip155Caip10AccountIdConstructorParams, MAX_WALLET_RPC_RESPONSE_CEILING_BYTES,
    MAX_WALLET_SIGNING_DEADLINE_MILLIS, MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS,
    MalformedWalletSessionBindingParamsOverrides, WalletCallBounds,
    WalletCallBoundsConstructorParams, WalletCustodyIsolationPosture, WalletEncodingVersion,
    WalletIdentifier, WalletMemberDeclaration, WalletOperationKind, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
    build_malformed_wallet_session_binding, build_wallet_execution_context,
};

use super::contract_consumer_admitted::default_valid_ticket_fixture;
use super::contract_fixtures::{
    build_scoped_plan_params, synthesize_scoped_pq_anchor, synthesize_scoped_session,
    synthesize_scoped_signing_request,
};
use super::contract_types::derive_case_seed;
use super::interface_contract::{
    WalletConsumerContractCheck, WalletConsumerContractError, WalletConsumerRefusalCase,
    WalletConsumerRegressionCase, WalletConsumerSample,
};

fn alt_out_of_scope_account(
    namespace: Caip2ChainNamespace,
    base_account: &Caip10AccountId,
    check: WalletConsumerContractCheck,
) -> Result<Caip10AccountId, WalletConsumerContractError> {
    let alt_chain_num = if base_account.chain_id().chain_id() == 9_999_991_u64 {
        9_999_992_u64
    } else {
        9_999_991_u64
    };
    match namespace {
        Caip2ChainNamespace::Eip155 => {
            let alt_chain = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
                chain_id: alt_chain_num,
            })
            .map_err(|err| {
                WalletConsumerContractError::FixtureConstructionFailed {
                    check,
                    reason: format!("alt Base chain failed: {err}"),
                }
            })?;
            Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
                chain_id: alt_chain,
                address_bytes: [0xEE_u8; EVM_PRINCIPAL_ID_BYTES],
            })
            .map_err(
                |err| WalletConsumerContractError::FixtureConstructionFailed {
                    check,
                    reason: format!("alt Base account failed: {err}"),
                },
            )
            .map(Eip155Caip10AccountId::into_caip10_account_id)
        }
        Caip2ChainNamespace::ChainPq => {
            let alt_chain = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
                chain_id: alt_chain_num,
            })
            .map_err(|err| {
                WalletConsumerContractError::FixtureConstructionFailed {
                    check,
                    reason: format!("alt Chain_PQ chain failed: {err}"),
                }
            })?;
            ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
                chain_id: alt_chain,
                address_bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
            })
            .map_err(
                |err| WalletConsumerContractError::FixtureConstructionFailed {
                    check,
                    reason: format!("alt Chain_PQ account failed: {err}"),
                },
            )
            .map(ChainPqCaip10AccountId::into_caip10_account_id)
        }
    }
}

fn push_over_bounds_cases(
    declaration: &WalletMemberDeclaration,
    first_session_form: WalletSessionFormDescriptor,
    first_op: WalletOperationKind,
    base_case: &WalletConsumerRefusalCase,
    out: &mut Vec<WalletConsumerRegressionCase>,
) {
    let check = WalletConsumerContractCheck::JustOutsideDeclaredBoundsRefused;
    let default_ctx = build_wallet_execution_context(Default::default());
    let ceiling = declaration.call_bounds();

    let candidates: [(Option<WalletCallBounds>, u8); 3] = [
        (
            ceiling
                .signing_deadline_millis()
                .checked_add(1_u64)
                .filter(|&v| v <= MAX_WALLET_SIGNING_DEADLINE_MILLIS)
                .and_then(|signing_deadline_millis| {
                    WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
                        signing_deadline_millis,
                        max_rpc_response_bytes: ceiling.max_rpc_response_bytes(),
                        max_transient_retries: ceiling.max_transient_retries(),
                        initial_backoff_millis: ceiling.initial_backoff_millis(),
                        max_backoff_millis: ceiling.max_backoff_millis(),
                    })
                    .ok()
                }),
            0x31_u8,
        ),
        (
            ceiling
                .max_rpc_response_bytes()
                .checked_add(1_u32)
                .filter(|&v| v <= MAX_WALLET_RPC_RESPONSE_CEILING_BYTES)
                .and_then(|max_rpc_response_bytes| {
                    WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
                        signing_deadline_millis: ceiling.signing_deadline_millis(),
                        max_rpc_response_bytes,
                        max_transient_retries: ceiling.max_transient_retries(),
                        initial_backoff_millis: ceiling.initial_backoff_millis(),
                        max_backoff_millis: ceiling.max_backoff_millis(),
                    })
                    .ok()
                }),
            0x32_u8,
        ),
        (
            ceiling
                .max_transient_retries()
                .checked_add(1_u8)
                .filter(|&v| v <= MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS)
                .and_then(|max_transient_retries| {
                    WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
                        signing_deadline_millis: ceiling.signing_deadline_millis(),
                        max_rpc_response_bytes: ceiling.max_rpc_response_bytes(),
                        max_transient_retries,
                        initial_backoff_millis: ceiling.initial_backoff_millis().or(Some(100_u64)),
                        max_backoff_millis: ceiling.max_backoff_millis().or(Some(500_u64)),
                    })
                    .ok()
                }),
            0x33_u8,
        ),
    ];

    for (maybe_bounds, salt) in candidates {
        if let Some(over_bounds) = maybe_bounds
            && let Ok((plan, ..)) = build_scoped_plan_params(
                declaration,
                first_session_form,
                first_op,
                WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                declaration.session_auth_policy(),
                over_bounds,
            )
        {
            let mut case = base_case.clone();
            case.plan_params = plan;
            case.presence_ticket = Some(default_valid_ticket_fixture(salt));
            out.push(WalletConsumerRegressionCase {
                check,
                execution_context: default_ctx,
                sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(case)),
            });
        }
    }
}

fn alt_out_of_scope_account_on_same_chain(
    declaration: &WalletMemberDeclaration,
    base_account: &Caip10AccountId,
    check: WalletConsumerContractCheck,
) -> Result<Option<Caip10AccountId>, WalletConsumerContractError> {
    let candidates: [u8; 8] = [0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66];
    for fill in candidates {
        let candidate = match base_account.clone().into_narrowing() {
            Caip10AccountIdNarrowing::Eip155(evm) => {
                Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
                    chain_id: evm.chain_id().clone(),
                    address_bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                })
                .map_err(
                    |err| WalletConsumerContractError::FixtureConstructionFailed {
                        check,
                        reason: format!("same-chain out-of-scope Base account failed: {err}"),
                    },
                )?
                .into_caip10_account_id()
            }
            Caip10AccountIdNarrowing::ChainPq(pq) => {
                ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
                    chain_id: pq.chain_id().clone(),
                    address_bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                })
                .map_err(
                    |err| WalletConsumerContractError::FixtureConstructionFailed {
                        check,
                        reason: format!("same-chain out-of-scope Chain_PQ account failed: {err}"),
                    },
                )?
                .into_caip10_account_id()
            }
        };
        if !declaration.access_scope().admits_account(&candidate) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn push_non_mldsa87_chain_pq_case(
    declaration: &WalletMemberDeclaration,
    first_op: WalletOperationKind,
    seed: [u8; 32],
    out: &mut Vec<WalletConsumerRegressionCase>,
) -> Result<(), WalletConsumerContractError> {
    let pq_form = WalletSessionFormDescriptor::WalletConnectChainPqSignIntent;
    if !declaration.accepted_session_forms().contains(&pq_form) {
        return Ok(());
    }
    let check = WalletConsumerContractCheck::JustOutsideDeclaredBoundsRefused;
    let (pq_plan, pq_account, pq_contract, pq_action, pq_scheme) = build_scoped_plan_params(
        declaration,
        pq_form,
        first_op,
        WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        declaration.session_auth_policy(),
        declaration.call_bounds(),
    )
    .map_err(|reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason })?;
    let (_valid_pq_session, pq_commitment) = synthesize_scoped_session(
        derive_case_seed(seed, 0x75_u8, 0_u32),
        pq_form,
        &pq_account,
        pq_scheme,
    )
    .map_err(|reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason })?;
    let pq_principal = pq_account
        .principal()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
        .map_err(
            |err| WalletConsumerContractError::FixtureConstructionFailed {
                check,
                reason: format!("Chain_PQ account principal decode failed: {err}"),
            },
        )?;
    let PrincipalIdView::ProtocolBytes64(pq_addr) = pq_principal else {
        return Err(WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: "Chain_PQ account principal was not ProtocolBytes64".to_owned(),
        });
    };
    let mut non_mldsa_bytes = Vec::with_capacity(pq_form.encoded_byte_length());
    non_mldsa_bytes.push(WalletEncodingVersion::V1.wire_code());
    non_mldsa_bytes.push(WalletIdentifier::WalletConnect.wire_code());
    non_mldsa_bytes.push(Caip2ChainNamespace::ChainPq.wire_code());
    non_mldsa_bytes.extend_from_slice(&pq_account.chain_id().chain_id().to_be_bytes());
    non_mldsa_bytes.extend_from_slice(&pq_addr.bytes);
    non_mldsa_bytes.push(WalletSigningProtocol::ChainPqCtSignIntent.wire_code());
    non_mldsa_bytes.extend_from_slice(&SignatureSchemeId::Secp256k1.wire_code().to_be_bytes());
    non_mldsa_bytes.extend_from_slice(&pq_commitment);
    non_mldsa_bytes.push(WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets.wire_code());
    let non_mldsa_session =
        build_malformed_wallet_session_binding(MalformedWalletSessionBindingParamsOverrides {
            form_descriptor: Some(pq_form),
            raw_bytes: Some(non_mldsa_bytes),
        });
    let pq_request = match first_op {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => Some(
            synthesize_scoped_signing_request(
                derive_case_seed(seed, 0x76_u8, 0_u32),
                pq_form.compatible_signing_request_form(),
                &pq_account,
                &pq_contract,
                pq_action,
                pq_scheme,
                pq_commitment,
            )
            .map_err(|reason| {
                WalletConsumerContractError::FixtureConstructionFailed { check, reason }
            })?,
        ),
    };
    let pq_anchor_form = match pq_plan.pq_anchor_requirement() {
        WalletPqAnchorRequirement::RotationGuardedMlDsa87 => {
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
        }
        WalletPqAnchorRequirement::NotRequired
        | WalletPqAnchorRequirement::InitialOrRotatedMlDsa87 => declaration
            .accepted_pq_anchor_forms()
            .iter()
            .next()
            .copied()
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
    };
    let pq_anchor =
        synthesize_scoped_pq_anchor(derive_case_seed(seed, 0x77_u8, 0_u32), pq_anchor_form)
            .map_err(
                |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
            )?;
    out.push(WalletConsumerRegressionCase {
        check,
        execution_context: build_wallet_execution_context(Default::default()),
        sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(WalletConsumerRefusalCase {
            plan_params: pq_plan,
            operation: first_op,
            session_binding: non_mldsa_session,
            signing_request: pq_request,
            signer_key_commitment: None,
            pq_rotation_anchor: Some(pq_anchor),
            presence_ticket: Some(default_valid_ticket_fixture(0x3A)),
            session_auth: None,
        })),
    });
    Ok(())
}

fn base_plan_constructor_params(
    base_plan: &WalletStagePlanParams,
    declaration: &WalletMemberDeclaration,
) -> WalletStagePlanParamsConstructorParams {
    WalletStagePlanParamsConstructorParams {
        operation: base_plan.operation(),
        target_chain_id: base_plan.target_chain_id().clone(),
        expected_signing_protocol: base_plan.expected_signing_protocol(),
        expected_session_form: base_plan.expected_session_form(),
        expected_signing_request_form: base_plan.expected_signing_request_form(),
        expected_signer_account: base_plan.expected_signer_account().clone(),
        allowed_target_contracts: base_plan.allowed_target_contracts().clone(),
        allowed_actions: base_plan.allowed_actions().clone(),
        allowed_signing_schemes: base_plan.allowed_signing_schemes().clone(),
        pq_anchor_requirement: base_plan.pq_anchor_requirement(),
        presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        session_auth_policy: declaration.session_auth_policy(),
        call_bounds: declaration.call_bounds(),
    }
}

fn push_mutated_plan_case(
    base_case: &WalletConsumerRefusalCase,
    params: WalletStagePlanParamsConstructorParams,
    salt: u8,
    out: &mut Vec<WalletConsumerRegressionCase>,
) {
    if let Ok(plan_params) = WalletStagePlanParams::try_new(params) {
        let mut case = base_case.clone();
        case.plan_params = plan_params;
        case.presence_ticket = Some(default_valid_ticket_fixture(salt));
        out.push(WalletConsumerRegressionCase {
            check: WalletConsumerContractCheck::JustOutsideDeclaredBoundsRefused,
            execution_context: build_wallet_execution_context(Default::default()),
            sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(case)),
        });
    }
}

pub(super) fn build_outside_declared_bounds_cases(
    declaration: &WalletMemberDeclaration,
    seed: [u8; 32],
) -> Result<Vec<WalletConsumerRegressionCase>, WalletConsumerContractError> {
    let check = WalletConsumerContractCheck::JustOutsideDeclaredBoundsRefused;
    let first_session_form = *declaration
        .accepted_session_forms()
        .iter()
        .next()
        .ok_or_else(|| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: "declaration has no accepted session form".to_owned(),
        })?;
    let first_op = *declaration
        .accepted_operations()
        .iter()
        .next()
        .ok_or_else(|| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: "declaration has no accepted operation".to_owned(),
        })?;
    let (base_plan, base_account, base_contract, base_action, base_scheme) =
        build_scoped_plan_params(
            declaration,
            first_session_form,
            first_op,
            WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
            declaration.session_auth_policy(),
            declaration.call_bounds(),
        )
        .map_err(
            |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
        )?;
    let (valid_session, sampled_commitment) = synthesize_scoped_session(
        derive_case_seed(seed, 0x71_u8, 0_u32),
        first_session_form,
        &base_account,
        base_scheme,
    )
    .map_err(|reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason })?;
    let valid_request = match first_op {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => Some(
            synthesize_scoped_signing_request(
                derive_case_seed(seed, 0x72_u8, 0_u32),
                first_session_form.compatible_signing_request_form(),
                &base_account,
                &base_contract,
                base_action,
                base_scheme,
                sampled_commitment,
            )
            .map_err(|reason| {
                WalletConsumerContractError::FixtureConstructionFailed { check, reason }
            })?,
        ),
    };
    let valid_pq = match base_plan.pq_anchor_requirement() {
        WalletPqAnchorRequirement::NotRequired => None,
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87 => declaration
            .accepted_pq_anchor_forms()
            .iter()
            .next()
            .copied()
            .map(|f| synthesize_scoped_pq_anchor(derive_case_seed(seed, 0x74_u8, 0_u32), f))
            .transpose()
            .map_err(
                |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
            )?,
        WalletPqAnchorRequirement::RotationGuardedMlDsa87 => Some(
            synthesize_scoped_pq_anchor(
                derive_case_seed(seed, 0x74_u8, 0_u32),
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            )
            .map_err(|reason| {
                WalletConsumerContractError::FixtureConstructionFailed { check, reason }
            })?,
        ),
    };
    let default_ctx = build_wallet_execution_context(Default::default());
    let base_case = WalletConsumerRefusalCase {
        plan_params: base_plan.clone(),
        operation: first_op,
        session_binding: valid_session,
        signing_request: valid_request,
        signer_key_commitment: None,
        pq_rotation_anchor: valid_pq,
        presence_ticket: Some(default_valid_ticket_fixture(0x30)),
        session_auth: None,
    };
    let mut out = Vec::new();

    push_over_bounds_cases(
        declaration,
        first_session_form,
        first_op,
        &base_case,
        &mut out,
    );

    let alt_account =
        alt_out_of_scope_account(first_session_form.caip2_namespace(), &base_account, check)?;
    if !declaration
        .access_scope()
        .admits_chain(alt_account.chain_id())
    {
        let mut params = base_plan_constructor_params(&base_plan, declaration);
        params.target_chain_id = alt_account.chain_id().clone();
        params.expected_signer_account = alt_account.clone();
        push_mutated_plan_case(&base_case, params, 0x34, &mut out);
    }

    if let Some(same_chain_out_account) =
        alt_out_of_scope_account_on_same_chain(declaration, &base_account, check)?
    {
        let mut params = base_plan_constructor_params(&base_plan, declaration);
        params.expected_signer_account = same_chain_out_account;
        push_mutated_plan_case(&base_case, params, 0x38, &mut out);
    }

    if let Some((unsupported_scheme, scheme_action)) = SignatureSchemeId::ALL
        .into_iter()
        .filter(|scheme| !declaration.supported_signing_schemes().contains(scheme))
        .find_map(|scheme| {
            declaration
                .access_scope()
                .allowed_actions()
                .iter()
                .copied()
                .find(|&action| {
                    base_plan
                        .expected_signing_protocol()
                        .admits_signer_scheme(scheme, action)
                })
                .map(|action| (scheme, action))
        })
    {
        let mut params = base_plan_constructor_params(&base_plan, declaration);
        params.allowed_actions = BTreeSet::from([scheme_action]);
        params.allowed_signing_schemes = BTreeSet::from([unsupported_scheme]);
        if scheme_action == IntentActionKind::RotatePqKeyCommitment {
            params.pq_anchor_requirement = WalletPqAnchorRequirement::RotationGuardedMlDsa87;
        }
        push_mutated_plan_case(&base_case, params, 0x39, &mut out);
    }

    push_non_mldsa87_chain_pq_case(declaration, first_op, seed, &mut out)?;

    let alt_contract = match first_session_form.signing_protocol().principal_form() {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0xFE_u8; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [0xFE_u8; BYTES64_IDENTIFIER_BYTES],
                }),
            })
        }
    }
    .map_err(
        |err| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: format!("alt contract construction failed: {err}"),
        },
    )?;
    if !declaration
        .access_scope()
        .admits_target_contract(&alt_contract)
    {
        let mut params = base_plan_constructor_params(&base_plan, declaration);
        params.allowed_target_contracts = BTreeSet::from([alt_contract]);
        push_mutated_plan_case(&base_case, params, 0x35, &mut out);
    }

    if let Some(out_action) = IntentActionKind::ALL
        .into_iter()
        .find(|&action| !declaration.access_scope().admits_action(action))
    {
        let mut params = base_plan_constructor_params(&base_plan, declaration);
        params.allowed_actions = BTreeSet::from([out_action]);
        params.allowed_signing_schemes = if out_action == IntentActionKind::RotatePqKeyCommitment
            || first_session_form.caip2_namespace() == Caip2ChainNamespace::ChainPq
        {
            BTreeSet::from([SignatureSchemeId::MlDsa87])
        } else {
            BTreeSet::from([base_scheme])
        };
        if out_action == IntentActionKind::RotatePqKeyCommitment {
            params.pq_anchor_requirement = WalletPqAnchorRequirement::RotationGuardedMlDsa87;
        }
        push_mutated_plan_case(&base_case, params, 0x36, &mut out);
    }

    let (mismatched_session, _) = synthesize_scoped_session(
        derive_case_seed(seed, 0x73_u8, 0_u32),
        first_session_form,
        &alt_account,
        base_scheme,
    )
    .map_err(|reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason })?;
    let mut mismatch_case = base_case;
    mismatch_case.session_binding = mismatched_session;
    mismatch_case.presence_ticket = Some(default_valid_ticket_fixture(0x37));
    out.push(WalletConsumerRegressionCase {
        check,
        execution_context: default_ctx,
        sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(mismatch_case)),
    });

    Ok(out)
}
