//! Synchronous consumer-contract case builder for shrinking malformed product encodings under valid form descriptors with move-only ticket recovery (`IW-07@v2`, `BS32@v2`).

use protocol_products::key_commitment::{
    arb_malformed_handshake_key_commitment, arb_malformed_pq_key_commitment,
};

use crate::declaration::{
    WalletMemberDeclaration, WalletOperationKind, WalletPresenceTicketPolicy,
    WalletSessionFormDescriptor, arb_malformed_wallet_session_binding_for_form,
    arb_malformed_wallet_signing_request_for_form, build_wallet_execution_context,
};

use super::contract_active_session::{
    ConsumerBaselineParams, PinnedActiveSession, build_consumer_baseline_for_session,
    build_pinned_plan_params,
};
use super::contract_consumer_admitted::default_valid_ticket_fixture;
use super::contract_fixtures::build_scoped_plan_params;
use super::contract_types::{derive_case_seed, draw_seeded_sample};
use super::interface_contract::{
    WalletConsumerContractCheck, WalletConsumerContractError, WalletConsumerRefusalCase,
    WalletConsumerRegressionCase, WalletConsumerSample,
};

pub(super) fn build_malformed_case_for_index(
    declaration: &WalletMemberDeclaration,
    session_form: WalletSessionFormDescriptor,
    pinned_active: Option<&PinnedActiveSession>,
    base_seed: [u8; 32],
    case_index: u32,
) -> Result<Vec<WalletConsumerRegressionCase>, WalletConsumerContractError> {
    let check = WalletConsumerContractCheck::MalformedEncodingsRefusedWithTicketRecovery;
    let first_op = *declaration
        .accepted_operations()
        .iter()
        .next()
        .ok_or_else(|| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: "declaration has no accepted operation".to_owned(),
        })?;
    let baseline = build_consumer_baseline_for_session(ConsumerBaselineParams {
        declaration,
        session_form,
        pinned_active,
        operation: first_op,
        call_bounds: declaration.call_bounds(),
        base_seed,
        domain_tags: [0x81_u8, 0x82_u8, 0x83_u8],
        case_index,
    })
    .map_err(|reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason })?;
    let base_plan = baseline.plan_params;
    let base_scheme = baseline.scheme;
    let valid_session = baseline.session_binding;
    let valid_request = baseline.signing_request;
    let valid_pq = baseline.pq_rotation_anchor;
    let default_ctx = build_wallet_execution_context(Default::default());
    let ticket_salt = u8::try_from(case_index.checked_rem(200_u32).unwrap_or(0_u32))
        .unwrap_or(1_u8)
        .saturating_add(0x40_u8);
    let mut cases = Vec::new();

    let bad_session = draw_seeded_sample(
        derive_case_seed(base_seed, 0x91_u8, case_index),
        &arb_malformed_wallet_session_binding_for_form(session_form),
    )
    .map_err(|reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason })?;
    cases.push(WalletConsumerRegressionCase {
        check,
        execution_context: default_ctx,
        sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(WalletConsumerRefusalCase {
            plan_params: base_plan.clone(),
            operation: first_op,
            session_binding: bad_session,
            signing_request: valid_request.clone(),
            signer_key_commitment: None,
            pq_rotation_anchor: valid_pq.clone(),
            presence_ticket: Some(default_valid_ticket_fixture(ticket_salt)),
            session_auth: None,
        })),
    });

    if declaration
        .accepted_operations()
        .contains(&WalletOperationKind::SignExplicitNonceIntent)
    {
        let sign_plan = match pinned_active {
            Some(pinned) if pinned.session_form == session_form => build_pinned_plan_params(
                pinned,
                WalletOperationKind::SignExplicitNonceIntent,
                WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                declaration.session_auth_policy(),
                declaration.call_bounds(),
            ),
            Some(_) | None => build_scoped_plan_params(
                declaration,
                session_form,
                WalletOperationKind::SignExplicitNonceIntent,
                WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                declaration.session_auth_policy(),
                declaration.call_bounds(),
            )
            .map(|(plan, ..)| plan),
        }
        .map_err(
            |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
        )?;
        let bad_req = draw_seeded_sample(
            derive_case_seed(base_seed, 0x92_u8, case_index),
            &arb_malformed_wallet_signing_request_for_form(
                session_form.compatible_signing_request_form(),
            ),
        )
        .map_err(
            |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
        )?;
        cases.push(WalletConsumerRegressionCase {
            check,
            execution_context: default_ctx,
            sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(
                WalletConsumerRefusalCase {
                    plan_params: sign_plan,
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    session_binding: valid_session.clone(),
                    signing_request: Some(bad_req),
                    signer_key_commitment: None,
                    pq_rotation_anchor: valid_pq.clone(),
                    presence_ticket: Some(default_valid_ticket_fixture(
                        ticket_salt.saturating_add(1_u8),
                    )),
                    session_auth: None,
                },
            )),
        });
    }

    if let Some(&hc_form) = declaration
        .accepted_signer_commitment_forms()
        .iter()
        .find(|&&f| f.admits_scheme(base_scheme))
    {
        let bad_hc = draw_seeded_sample(
            derive_case_seed(base_seed, 0x93_u8, case_index),
            &arb_malformed_handshake_key_commitment(hc_form),
        )
        .map_err(
            |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
        )?;
        cases.push(WalletConsumerRegressionCase {
            check,
            execution_context: default_ctx,
            sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(
                WalletConsumerRefusalCase {
                    plan_params: base_plan.clone(),
                    operation: first_op,
                    session_binding: valid_session.clone(),
                    signing_request: valid_request.clone(),
                    signer_key_commitment: Some(bad_hc),
                    pq_rotation_anchor: valid_pq,
                    presence_ticket: Some(default_valid_ticket_fixture(
                        ticket_salt.saturating_add(2_u8),
                    )),
                    session_auth: None,
                },
            )),
        });
    }

    if let Some(&pq_form) = declaration
        .accepted_pq_anchor_forms()
        .iter()
        .find(|&&f| base_plan.pq_anchor_requirement().admits_form(Some(f)))
    {
        let bad_pq = draw_seeded_sample(
            derive_case_seed(base_seed, 0x94_u8, case_index),
            &arb_malformed_pq_key_commitment(pq_form),
        )
        .map_err(
            |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
        )?;
        cases.push(WalletConsumerRegressionCase {
            check,
            execution_context: default_ctx,
            sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(
                WalletConsumerRefusalCase {
                    plan_params: base_plan,
                    operation: first_op,
                    session_binding: valid_session,
                    signing_request: valid_request,
                    signer_key_commitment: None,
                    pq_rotation_anchor: Some(bad_pq),
                    presence_ticket: Some(default_valid_ticket_fixture(
                        ticket_salt.saturating_add(3_u8),
                    )),
                    session_auth: None,
                },
            )),
        });
    }

    Ok(cases)
}
