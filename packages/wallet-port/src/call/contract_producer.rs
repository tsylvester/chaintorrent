//! Reusable `test-support` producer-contract runner [`run_wallet_producer_contract`] verifying output form conformance, unsigned-intent transcript invariance, and `OutputEmission` presence-ticket commit receipts.

use super::contract_active_session::validate_active_session;
use super::contract_producer_cases::{build_seeded_producer_case, run_single_producer_case};
use super::contract_types::checked_increment_case_count;
use super::interface_contract::{
    MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
    WalletProducerContractDeps, WalletProducerContractError, WalletProducerContractFuture,
    WalletProducerContractParams, WalletProducerContractPayload,
    WalletProducerContractSuccessReturn,
};

/// Reusable `test-support` four-slot `Send`-future producer-contract test runner verifying output conformance, unsigned-intent transcript invariance, and `OutputEmission` commit receipts across persisted regressions and deterministic seeded samples (`IW-07@v2`, `BS32@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v4, BS32@v4, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2
/// // Contract: run_wallet_producer_contract refuses zero proptest_cases and unregistered target members ahead of fixture generation or call_wallet execution.
/// // Arrange: empty WalletCallDeps inside WalletProducerContractDeps and zero/unregistered WalletProducerContractParams.
/// // Act: invoke run_wallet_producer_contract and poll both Send futures to Ready.
/// // Assert: returns InvalidProptestCaseCount for 0 cases and UnregisteredTargetMember for empty deps.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use wallet_port::call::{
///     MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES, WalletCallDeps,
///     WalletProducerContractDeps, WalletProducerContractError, WalletProducerContractParams,
///     WalletProducerContractPayload, run_wallet_producer_contract,
/// };
/// use wallet_port::declaration::WalletIdentifier;
///
/// // Arrange
/// let deps = WalletProducerContractDeps {
///     call_deps: WalletCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(zero_res) = run_wallet_producer_contract(
///     &deps,
///     WalletProducerContractParams {
///         identifier: WalletIdentifier::Eip1193,
///         proptest_cases: 0,
///         seed: [0x11_u8; 32],
///     },
///     WalletProducerContractPayload {
///         active_session: None,
///         regression_cases: Vec::new(),
///     },
/// )
/// .as_mut()
/// .poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
/// let Poll::Ready(missing_res) = run_wallet_producer_contract(
///     &deps,
///     WalletProducerContractParams {
///         identifier: WalletIdentifier::WalletConnect,
///         proptest_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
///         seed: [0x11_u8; 32],
///     },
///     WalletProducerContractPayload {
///         active_session: None,
///         regression_cases: Vec::new(),
///     },
/// )
/// .as_mut()
/// .poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
///
/// // Assert
/// assert_eq!(
///     zero_res,
///     Err(WalletProducerContractError::InvalidProptestCaseCount {
///         min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
///         max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
///         actual_cases: 0,
///     })
/// );
/// assert_eq!(
///     missing_res,
///     Err(WalletProducerContractError::UnregisteredTargetMember {
///         identifier: WalletIdentifier::WalletConnect,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_wallet_producer_contract<'a>(
    deps: &'a WalletProducerContractDeps,
    params: WalletProducerContractParams,
    payload: WalletProducerContractPayload,
) -> WalletProducerContractFuture<'a> {
    Box::pin(async move {
        if params.proptest_cases < MIN_WALLET_CONTRACT_PROPTEST_CASES
            || params.proptest_cases > MAX_WALLET_CONTRACT_PROPTEST_CASES
        {
            return Err(WalletProducerContractError::InvalidProptestCaseCount {
                min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
                max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
                actual_cases: params.proptest_cases,
            });
        }
        let Some(registered) = deps.call_deps.members.get(&params.identifier) else {
            return Err(WalletProducerContractError::UnregisteredTargetMember {
                identifier: params.identifier,
            });
        };
        if registered.declaration.member_id() != params.identifier {
            return Err(WalletProducerContractError::DeclarationKeyMismatch {
                key: params.identifier,
                declared_member: registered.declaration.member_id(),
            });
        }

        let declaration = registered.declaration.clone();
        let pinned_active = match payload.active_session {
            Some(active_session) => Some(
                validate_active_session(&declaration, params.identifier, active_session).map_err(
                    |reason| WalletProducerContractError::InvalidActiveSession { reason },
                )?,
            ),
            None => None,
        };
        let mut cases_verified: u32 = 0_u32;

        for regression in &payload.regression_cases {
            run_single_producer_case(&deps.call_deps, params.identifier, regression).await?;
            cases_verified = checked_increment_case_count(cases_verified)
                .ok_or(WalletProducerContractError::CaseCounterOverflow)?;
        }

        let session_forms: Vec<_> = match pinned_active.as_ref() {
            Some(pinned) => vec![pinned.session_form],
            None => declaration
                .accepted_session_forms()
                .iter()
                .copied()
                .collect(),
        };
        let operations: Vec<_> = declaration.accepted_operations().iter().copied().collect();
        let mut seed_cursor: u32 = 0_u32;

        for session_form in session_forms {
            for operation in &operations {
                for _ in 0..params.proptest_cases {
                    let case = build_seeded_producer_case(
                        &declaration,
                        session_form,
                        pinned_active.as_ref(),
                        *operation,
                        params.seed,
                        seed_cursor,
                    )?;
                    seed_cursor = seed_cursor.wrapping_add(1_u32);
                    run_single_producer_case(&deps.call_deps, params.identifier, &case).await?;
                    cases_verified = checked_increment_case_count(cases_verified)
                        .ok_or(WalletProducerContractError::CaseCounterOverflow)?;
                }
            }
        }

        Ok(WalletProducerContractSuccessReturn { cases_verified })
    })
}
