//! Reusable four-slot port-contract runner [`run_at_rest_cipher_port_contract`] shared by substitute verification and adapter verification (`CR-07`).

use std::sync::Arc;

use crate::call::{
    AtRestConsumerContractDeps, AtRestConsumerContractParams, AtRestConsumerContractPayload,
    AtRestProducerContractDeps, AtRestProducerContractParams, AtRestProducerContractPayload,
    run_at_rest_cipher_consumer_contract, run_at_rest_cipher_producer_contract,
};

use super::interface::{
    AtRestPortContractDeps, AtRestPortContractError, AtRestPortContractFuture,
    AtRestPortContractParams, AtRestPortContractPayload, AtRestPortContractSuccessReturn,
};
use super::port_contract_checks_auth::{
    run_aad_and_tag_authentication, run_fresh_nonce_distinctness,
};
use super::port_contract_checks_erase_guard::{
    run_direct_port_guard_and_resume_rejection, run_idempotent_erase_and_post_erase_refusal,
};
use super::port_contract_checks_lifecycle::{
    run_multi_use_keyring_and_pairwise_open, run_single_use_claim_once_lifecycle,
};
use super::port_contract_helpers::checked_increment;

/// Executes all seven [`super::AtRestPortContractCheck`] suites over injected concrete-free [`AtRestPortContractDeps`] with zero OS clock reads (`CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, BRANCH-PORT-CONTRACT-INVALID-PARAMS-OR-UNBOUND-MEMBER
/// // Contract: run_at_rest_cipher_port_contract refuses cases_per_form == 0 fail-closed with InvalidCaseCount.
/// // Arrange: default AtRestPortContractDeps, params with cases_per_form == 0, and default payload.
/// // Act: invoke run_at_rest_cipher_port_contract and poll the returned sendable future.
/// // Assert: yields Err(AtRestPortContractError::InvalidCaseCount).
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use at_rest_cipher_port::port_substitute::{
///     AtRestPortContractError, AtRestPortContractParamsOverrides,
///     build_at_rest_port_contract_deps, build_at_rest_port_contract_params,
///     build_at_rest_port_contract_payload, run_at_rest_cipher_port_contract,
/// };
///
/// // Arrange
/// let deps = build_at_rest_port_contract_deps(Default::default());
/// let params = build_at_rest_port_contract_params(AtRestPortContractParamsOverrides {
///     cases_per_form: Some(0),
///     ..Default::default()
/// });
/// let payload = build_at_rest_port_contract_payload(Default::default());
///
/// // Act
/// let mut fut = run_at_rest_cipher_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(result) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     panic!("expected ready InvalidCaseCount refusal");
/// };
///
/// // Assert
/// assert_eq!(result, Err(AtRestPortContractError::InvalidCaseCount));
/// ```
pub fn run_at_rest_cipher_port_contract<'a>(
    deps: &'a AtRestPortContractDeps,
    params: AtRestPortContractParams,
    payload: AtRestPortContractPayload,
) -> AtRestPortContractFuture<'a> {
    Box::pin(async move {
        if params.cases_per_form == 0 {
            return Err(AtRestPortContractError::InvalidCaseCount);
        }
        if params.declaration.member_identifier() != params.identifier {
            return Err(AtRestPortContractError::DeclarationIdentifierMismatch {
                expected_identifier: params.identifier,
                declaration_identifier: params.declaration.member_identifier(),
            });
        }
        let Some(direct_port) = deps
            .call_deps
            .members
            .get(&params.identifier)
            .map(Arc::clone)
        else {
            return Err(AtRestPortContractError::UnboundPortMember {
                identifier: params.identifier,
            });
        };

        let mut checks_verified = 0_usize;
        let mut cases_verified = 0_usize;
        let mut step = 10_000_u64;

        // 1. ProducerAndConsumerConformance
        let producer_summary = run_at_rest_cipher_producer_contract(
            &AtRestProducerContractDeps {
                call_deps: deps.call_deps.clone(),
            },
            AtRestProducerContractParams {
                identifier: params.identifier,
                declaration: params.declaration.clone(),
                cases_per_form: params.cases_per_form,
            },
            AtRestProducerContractPayload { seed: payload.seed },
        )
        .await
        .map_err(AtRestPortContractError::ProducerContract)?;
        checked_increment(&mut cases_verified, producer_summary.cases_verified)?;

        let consumer_summary = run_at_rest_cipher_consumer_contract(
            &AtRestConsumerContractDeps {
                call_deps: deps.call_deps.clone(),
            },
            AtRestConsumerContractParams {
                identifier: params.identifier,
                declaration: params.declaration.clone(),
                cases_per_form: params.cases_per_form,
            },
            AtRestConsumerContractPayload {
                seed: payload.seed,
                regressions: payload.consumer_regressions,
            },
        )
        .await
        .map_err(AtRestPortContractError::ConsumerVerification)?;
        checked_increment(&mut cases_verified, consumer_summary.cases_verified)?;
        checked_increment(&mut checks_verified, 1)?;

        // 2. FreshNonceDistinctness
        run_fresh_nonce_distinctness(deps, &params, payload.seed, &mut step, &mut cases_verified)
            .await?;
        checked_increment(&mut checks_verified, 1)?;

        // 3. AssociatedDataAndTagAuthentication
        run_aad_and_tag_authentication(deps, &params, payload.seed, &mut step, &mut cases_verified)
            .await?;
        checked_increment(&mut checks_verified, 1)?;

        // 4. SingleUseClaimOnceLifecycle
        run_single_use_claim_once_lifecycle(
            deps,
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;
        checked_increment(&mut checks_verified, 1)?;

        // 5. MultiUseKeyringAndPairwiseOpen
        run_multi_use_keyring_and_pairwise_open(
            deps,
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;
        checked_increment(&mut checks_verified, 1)?;

        // 6. IdempotentEraseAndPostEraseRefusal
        run_idempotent_erase_and_post_erase_refusal(
            deps,
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;
        checked_increment(&mut checks_verified, 1)?;

        // 7. DirectPortGuardAndResumeRejection
        run_direct_port_guard_and_resume_rejection(
            direct_port.as_ref(),
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;
        checked_increment(&mut checks_verified, 1)?;

        Ok(AtRestPortContractSuccessReturn {
            checks_verified,
            cases_verified,
        })
    })
}
