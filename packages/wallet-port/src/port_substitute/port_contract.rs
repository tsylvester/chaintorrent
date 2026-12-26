//! Reusable four-slot `Send`-future port-contract runner [`run_wallet_port_contract`] verifying [`super::WalletPortSubstitute`] and external wallet adapters across all eight [`super::WalletPortContractCheck`] invariants.

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::call::{
    WalletCallDeps, WalletConsumerContractDeps, WalletConsumerContractParams,
    WalletConsumerContractPayload, WalletProducerContractDeps, WalletProducerContractParams,
    WalletProducerContractPayload, run_wallet_consumer_contract, run_wallet_producer_contract,
};
use crate::declaration::{
    WalletIdentifier, WalletMemberDeclaration, WalletSessionBinding,
    WalletSessionBindingReceiptParams,
};

use super::interface::{
    MAX_WALLET_PORT_CONTRACT_CASES, MIN_WALLET_PORT_CONTRACT_CASES, WalletPortContractCheck,
};
use super::interface_contract::{
    WalletPortContractDeps, WalletPortContractError, WalletPortContractFuture,
    WalletPortContractParams, WalletPortContractPayload, WalletPortContractSuccessReturn,
};
use super::port_contract_cases::execute_port_case;
use super::port_contract_seed::{
    PreparedPortCase, ValidatedActiveSession, materialize_seeded_port_cases,
};

fn validate_port_active_session(
    declaration: &WalletMemberDeclaration,
    target_identifier: WalletIdentifier,
    active_session: WalletSessionBinding,
) -> Result<ValidatedActiveSession, String> {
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
    Ok(ValidatedActiveSession {
        session_binding: active_session,
        session_form,
        view,
        allowed_actions,
        allowed_contracts,
    })
}

/// Reusable four-slot `Send`-future port-contract test runner verifying `WalletPortSubstitute` and external wallet adapters across all eight [`WalletPortContractCheck`] invariants plus delegated producer and consumer contracts (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v3, BS32@v3, BRANCH-PORT-CONTRACT-INVALID-PARAMS-OR-DECLARATION, BRANCH-PORT-CONTRACT-PASS
/// // Contract: run_wallet_port_contract refuses invalid case counts ahead of execution and passes across all eight WalletPortContractCheck invariants against default WalletPortSubstitute handles.
/// // Arrange: default WalletPortContractDeps and WalletPortContractPayload, plus one zero-case params and one valid params.
/// // Act: invoke run_wallet_port_contract on both params and poll both Send futures to Ready.
/// // Assert: zero cases returns InvalidCaseCount while valid params returns Ok with checks_passed == 8 and non-zero verified case counts.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use wallet_port::port_substitute::{
///     MAX_WALLET_PORT_CONTRACT_CASES, MIN_WALLET_PORT_CONTRACT_CASES,
///     WalletPortContractError, WalletPortContractParamsOverrides,
///     build_wallet_port_contract_deps, build_wallet_port_contract_params,
///     build_wallet_port_contract_payload, run_wallet_port_contract,
/// };
///
/// // Arrange
/// let deps = build_wallet_port_contract_deps(Default::default());
/// let payload = build_wallet_port_contract_payload(Default::default());
/// let invalid_params = build_wallet_port_contract_params(WalletPortContractParamsOverrides {
///     proptest_cases: Some(0),
///     ..Default::default()
/// });
/// let valid_params = build_wallet_port_contract_params(Default::default());
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(invalid_res) = run_wallet_port_contract(&deps, invalid_params, payload.clone())
///     .as_mut()
///     .poll(&mut cx)
/// else {
///     return Err("invalid future must resolve immediately".into());
/// };
/// let Poll::Ready(valid_res) = run_wallet_port_contract(&deps, valid_params, payload)
///     .as_mut()
///     .poll(&mut cx)
/// else {
///     return Err("valid future must resolve immediately".into());
/// };
///
/// // Assert
/// assert_eq!(
///     invalid_res,
///     Err(WalletPortContractError::InvalidCaseCount {
///         min_cases: MIN_WALLET_PORT_CONTRACT_CASES,
///         max_cases: MAX_WALLET_PORT_CONTRACT_CASES,
///         actual_cases: 0,
///     })
/// );
/// let summary = valid_res?;
/// assert_eq!(summary.checks_passed, 8);
/// assert!(summary.cases_verified >= 8);
/// assert!(summary.producer_cases_verified >= 2);
/// assert!(summary.consumer_cases_verified >= 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_wallet_port_contract<'a>(
    deps: &'a WalletPortContractDeps,
    params: WalletPortContractParams,
    payload: WalletPortContractPayload,
) -> WalletPortContractFuture<'a> {
    if params.proptest_cases < MIN_WALLET_PORT_CONTRACT_CASES
        || params.proptest_cases > MAX_WALLET_PORT_CONTRACT_CASES
    {
        return Box::pin(async move {
            Err(WalletPortContractError::InvalidCaseCount {
                min_cases: MIN_WALLET_PORT_CONTRACT_CASES,
                max_cases: MAX_WALLET_PORT_CONTRACT_CASES,
                actual_cases: params.proptest_cases,
            })
        });
    }
    let declared_member = deps.ready_member.declaration.member_id();
    if declared_member != params.identifier {
        return Box::pin(async move {
            Err(WalletPortContractError::DeclarationIdentifierMismatch {
                expected: params.identifier,
                declared: declared_member,
            })
        });
    }

    let validated_active = match validate_port_active_session(
        &deps.ready_member.declaration,
        params.identifier,
        payload.active_session.clone(),
    ) {
        Ok(active) => active,
        Err(reason) => {
            return Box::pin(async move {
                Err(WalletPortContractError::InvalidActiveSession { reason })
            });
        }
    };

    let mut prepared_cases: Vec<PreparedPortCase> = payload
        .port_regression_cases
        .iter()
        .map(PreparedPortCase::from_regression)
        .collect();

    let seeded_cases = match materialize_seeded_port_cases(
        &deps.ready_member.declaration,
        params.identifier,
        &validated_active,
        params.proptest_cases,
        params.seed,
    ) {
        Ok(cases) => cases,
        Err(err) => return Box::pin(async move { Err(err) }),
    };
    prepared_cases.extend(seeded_cases);

    let active_session = payload.active_session;
    let producer_regression_cases = payload.producer_regression_cases;
    let consumer_regression_cases = payload.consumer_regression_cases;

    Box::pin(async move {
        let ready_call_deps = WalletCallDeps {
            members: BTreeMap::from([(params.identifier, deps.ready_member.clone())]),
        };

        let producer_summary = run_wallet_producer_contract(
            &WalletProducerContractDeps {
                call_deps: ready_call_deps.clone(),
            },
            WalletProducerContractParams {
                identifier: params.identifier,
                proptest_cases: params.proptest_cases,
                seed: params.seed,
            },
            WalletProducerContractPayload {
                active_session: Some(active_session.clone()),
                regression_cases: producer_regression_cases,
            },
        )
        .await
        .map_err(|error| WalletPortContractError::ProducerContractFailed {
            error: Box::new(error),
        })?;

        let consumer_summary = run_wallet_consumer_contract(
            &WalletConsumerContractDeps {
                call_deps: ready_call_deps.clone(),
            },
            WalletConsumerContractParams {
                identifier: params.identifier,
                proptest_cases: params.proptest_cases,
                seed: params.seed,
            },
            WalletConsumerContractPayload {
                active_session: Some(active_session),
                regression_cases: consumer_regression_cases,
            },
        )
        .await
        .map_err(|error| WalletPortContractError::ConsumerContractFailed {
            error: Box::new(error),
        })?;

        let mut cases_verified: u32 = 0_u32;
        for case in &prepared_cases {
            execute_port_case(deps, &ready_call_deps, params.identifier, case).await?;
            cases_verified = cases_verified
                .checked_add(1_u32)
                .ok_or(WalletPortContractError::CaseCounterOverflow)?;
        }

        let checks_passed = u32::try_from(WalletPortContractCheck::ALL.len()).unwrap_or(8_u32);
        Ok(WalletPortContractSuccessReturn {
            checks_passed,
            cases_verified,
            producer_cases_verified: producer_summary.cases_verified,
            consumer_cases_verified: consumer_summary.cases_verified,
        })
    })
}
