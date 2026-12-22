//! Reusable `test-support` consumer-contract runner [`run_wallet_consumer_contract`] verifying accepted forms and declared bound extremes, unaccepted descriptor/secret refusals, out-of-bounds refusals, malformed encodings, and constant-time single-use ticket move recovery.

use super::contract_active_session::validate_active_session;
use super::contract_consumer_admitted::{
    build_admitted_boundary_cases, build_unaccepted_descriptor_cases,
};
use super::contract_consumer_bounds::build_outside_declared_bounds_cases;
use super::contract_consumer_cases::run_single_consumer_case;
use super::contract_consumer_malformed::build_malformed_case_for_index;
use super::contract_types::checked_increment_case_count;
use super::interface_contract::{
    MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
    WalletConsumerContractDeps, WalletConsumerContractError, WalletConsumerContractFuture,
    WalletConsumerContractParams, WalletConsumerContractPayload,
    WalletConsumerContractSuccessReturn,
};

/// Reusable `test-support` four-slot `Send`-future consumer-contract test runner verifying admitted bound extremes, unaccepted descriptor/secret refusals (`IW-07@v2`, `BS32@v2`), out-of-bounds refusals, and shrinking malformed encodings with constant-time single-use ticket recovery.
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v2, BS32@v2, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2
/// // Contract: run_wallet_consumer_contract refuses oversized proptest_cases and unregistered target members ahead of fixture generation or call_wallet execution.
/// // Arrange: empty WalletCallDeps inside WalletConsumerContractDeps and oversized/unregistered WalletConsumerContractParams.
/// // Act: invoke run_wallet_consumer_contract and poll both Send futures to Ready.
/// // Assert: returns InvalidProptestCaseCount for MAX + 1 cases and UnregisteredTargetMember for empty deps.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use wallet_port::call::{
///     MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES, WalletCallDeps,
///     WalletConsumerContractDeps, WalletConsumerContractError, WalletConsumerContractParams,
///     WalletConsumerContractPayload, run_wallet_consumer_contract,
/// };
/// use wallet_port::declaration::WalletIdentifier;
///
/// // Arrange
/// let deps = WalletConsumerContractDeps {
///     call_deps: WalletCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(oversized_res) = run_wallet_consumer_contract(
///     &deps,
///     WalletConsumerContractParams {
///         identifier: WalletIdentifier::Eip1193,
///         proptest_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES + 1,
///         seed: [0x22_u8; 32],
///     },
///     WalletConsumerContractPayload {
///         active_session: None,
///         regression_cases: Vec::new(),
///     },
/// )
/// .as_mut()
/// .poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
/// let Poll::Ready(missing_res) = run_wallet_consumer_contract(
///     &deps,
///     WalletConsumerContractParams {
///         identifier: WalletIdentifier::Eip1193,
///         proptest_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
///         seed: [0x22_u8; 32],
///     },
///     WalletConsumerContractPayload {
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
///     oversized_res,
///     Err(WalletConsumerContractError::InvalidProptestCaseCount {
///         min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
///         max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
///         actual_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES + 1,
///     })
/// );
/// assert_eq!(
///     missing_res,
///     Err(WalletConsumerContractError::UnregisteredTargetMember {
///         identifier: WalletIdentifier::Eip1193,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_wallet_consumer_contract<'a>(
    deps: &'a WalletConsumerContractDeps,
    params: WalletConsumerContractParams,
    payload: WalletConsumerContractPayload,
) -> WalletConsumerContractFuture<'a> {
    Box::pin(async move {
        if params.proptest_cases < MIN_WALLET_CONTRACT_PROPTEST_CASES
            || params.proptest_cases > MAX_WALLET_CONTRACT_PROPTEST_CASES
        {
            return Err(WalletConsumerContractError::InvalidProptestCaseCount {
                min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
                max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
                actual_cases: params.proptest_cases,
            });
        }
        let Some(registered) = deps.call_deps.members.get(&params.identifier) else {
            return Err(WalletConsumerContractError::UnregisteredTargetMember {
                identifier: params.identifier,
            });
        };
        if registered.declaration.member_id() != params.identifier {
            return Err(WalletConsumerContractError::DeclarationKeyMismatch {
                key: params.identifier,
                declared_member: registered.declaration.member_id(),
            });
        }

        let declaration = registered.declaration.clone();
        let pinned_active = match payload.active_session {
            Some(active_session) => Some(
                validate_active_session(&declaration, params.identifier, active_session).map_err(
                    |reason| WalletConsumerContractError::InvalidActiveSession { reason },
                )?,
            ),
            None => None,
        };
        let mut cases_verified: u32 = 0_u32;

        // 1. Replay persisted regression cases in deterministic sequence order
        for regression in &payload.regression_cases {
            run_single_consumer_case(&deps.call_deps, params.identifier, regression).await?;
            cases_verified = checked_increment_case_count(cases_verified)
                .ok_or(WalletConsumerContractError::CaseCounterOverflow)?;
        }

        // 2. Accepted forms and declared bound extremes
        let admitted_cases =
            build_admitted_boundary_cases(&declaration, pinned_active.as_ref(), params.seed)?;
        for case in &admitted_cases {
            run_single_consumer_case(&deps.call_deps, params.identifier, case).await?;
            cases_verified = checked_increment_case_count(cases_verified)
                .ok_or(WalletConsumerContractError::CaseCounterOverflow)?;
        }

        // 3. Unaccepted closed descriptor variants, BS32 namespace isolation, IW-07 secrets/single-use forms
        let unaccepted_cases =
            build_unaccepted_descriptor_cases(&declaration, pinned_active.as_ref(), params.seed)?;
        for case in &unaccepted_cases {
            run_single_consumer_case(&deps.call_deps, params.identifier, case).await?;
            cases_verified = checked_increment_case_count(cases_verified)
                .ok_or(WalletConsumerContractError::CaseCounterOverflow)?;
        }

        // 4. Inputs and plans just outside declared bounds, scope, and cross-slot parity
        let outside_cases =
            build_outside_declared_bounds_cases(&declaration, pinned_active.as_ref(), params.seed)?;
        for case in &outside_cases {
            run_single_consumer_case(&deps.call_deps, params.identifier, case).await?;
            cases_verified = checked_increment_case_count(cases_verified)
                .ok_or(WalletConsumerContractError::CaseCounterOverflow)?;
        }

        // 5. Shrinking malformed encodings under valid form descriptors with ticket move recovery
        let session_forms: Vec<_> = match pinned_active.as_ref() {
            Some(pinned) => vec![pinned.session_form],
            None => declaration
                .accepted_session_forms()
                .iter()
                .copied()
                .collect(),
        };
        let mut malformed_cursor: u32 = 0_u32;
        for session_form in session_forms {
            for _ in 0..params.proptest_cases {
                let batch = build_malformed_case_for_index(
                    &declaration,
                    session_form,
                    pinned_active.as_ref(),
                    params.seed,
                    malformed_cursor,
                )?;
                malformed_cursor = malformed_cursor.wrapping_add(1_u32);
                for case in &batch {
                    run_single_consumer_case(&deps.call_deps, params.identifier, case).await?;
                    cases_verified = checked_increment_case_count(cases_verified)
                        .ok_or(WalletConsumerContractError::CaseCounterOverflow)?;
                }
            }
        }

        Ok(WalletConsumerContractSuccessReturn { cases_verified })
    })
}
