//! Reusable `test-support` consumer-contract runner [`run_publisher_proof_consumer_contract`] verifying accepted forms, declared bounds, out-of-bound refusals, unaccepted/policy refusals (via both [`super::call_publisher_proof`] and direct [`crate::port::IPublisherProofPort::verify_proof`]), and malformed encodings for [`super`].

use std::sync::Arc;

use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PublisherProofEvidenceConstructorParamsOverrides,
    arb_malformed_publisher_proof_evidence_product, arb_publisher_proof_evidence_product_for_form,
    build_publisher_proof_evidence_product,
};
use crate::error::PublisherProofDisposition;

use super::contract_consumer_checks::{
    run_out_of_bound_refusals, run_unaccepted_and_policy_refusals, verify_accepted_consumer_sample,
    verify_malformed_evidence_case,
};
use super::contract_types::{
    derived_seed, lookup_registered_member, materialize_proptest_samples, plan_params_for_form,
};
use super::interface::{PublisherProofCallParams, PublisherProofCallPayload};
use super::interface_contract::{
    PublisherProofConsumerContractParams, PublisherProofContractCheck, PublisherProofContractDeps,
    PublisherProofContractError, PublisherProofContractFuture, PublisherProofContractPayload,
    PublisherProofContractSuccessReturn, RunPublisherProofConsumerContractFn,
};

/// Reusable `test-support` consumer-contract runner verifying accepted forms, declared bounds, out-of-bound refusals, unaccepted/policy/strength/posture refusals (via both [`super::call_publisher_proof`] and direct [`crate::port::IPublisherProofPort::verify_proof`]), and persisted plus shrinking malformed encodings (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-INVALID-SAMPLE-COUNT
/// // Contract: run_publisher_proof_consumer_contract fails closed on zero malformed_samples_per_form ahead of invoking any port.
/// // Arrange: default empty contract deps, consumer params with malformed_samples_per_form == 0, and default contract payload.
/// // Act: invoke run_publisher_proof_consumer_contract and poll the returned Send future to Ready.
/// // Assert: returns Err(InvalidSampleCount { check: ConsumerMalformedEncodingRefusal, requested_samples: 0 }).
/// use std::task::{Context, Poll, Waker};
///
/// use publisher_proof_port::call::{
///     PublisherProofConsumerContractParamsOverrides, PublisherProofContractCheck,
///     PublisherProofContractDepsOverrides, PublisherProofContractError,
///     PublisherProofContractPayloadOverrides, build_publisher_proof_consumer_contract_params,
///     build_publisher_proof_contract_deps, build_publisher_proof_contract_payload,
///     run_publisher_proof_consumer_contract,
/// };
///
/// // Arrange
/// let deps = build_publisher_proof_contract_deps(PublisherProofContractDepsOverrides::default());
/// let params = build_publisher_proof_consumer_contract_params(
///     PublisherProofConsumerContractParamsOverrides {
///         malformed_samples_per_form: Some(0),
///         ..Default::default()
///     },
/// );
/// let payload =
///     build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());
///
/// // Act
/// let mut fut = run_publisher_proof_consumer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("consumer contract future unexpectedly returned Pending"),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(PublisherProofContractError::InvalidSampleCount {
///         check: PublisherProofContractCheck::ConsumerMalformedEncodingRefusal,
///         requested_samples: 0,
///     })
/// );
/// ```
pub fn run_publisher_proof_consumer_contract<'a>(
    deps: &'a PublisherProofContractDeps,
    params: PublisherProofConsumerContractParams,
    payload: PublisherProofContractPayload,
) -> PublisherProofContractFuture<'a> {
    Box::pin(async move {
        if params.samples_per_form == 0 {
            return Err(PublisherProofContractError::InvalidSampleCount {
                check: PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
                requested_samples: 0,
            });
        }
        if params.malformed_samples_per_form == 0 {
            return Err(PublisherProofContractError::InvalidSampleCount {
                check: PublisherProofContractCheck::ConsumerMalformedEncodingRefusal,
                requested_samples: 0,
            });
        }

        let registered = lookup_registered_member(deps, params.identifier)?;
        let declaration = registered.declaration.clone();
        let port = Arc::clone(&registered.port);
        let max_window = declaration.max_supported_validity_window_seconds();
        let Some(&base_accepted_form) = declaration.accepted_evidence_forms().iter().next() else {
            return Err(PublisherProofContractError::MemberNotRegistered {
                identifier: params.identifier,
            });
        };

        let mut cases_verified = 0_usize;
        let mut forms_verified = 0_usize;

        // 1. Replay persisted valid regressions ahead of generated accepted samples
        for regression in payload.persisted_valid_regressions {
            let evidence_form = regression.form_descriptor();
            if !declaration.accepts_evidence_form(evidence_form) {
                continue;
            }
            let plan_params = plan_params_for_form(&declaration, evidence_form, max_window)
                .map_err(|_| PublisherProofContractError::AcceptedFormRejected {
                    check: PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
                    evidence_form,
                    disposition: PublisherProofDisposition::ValueRefusal,
                })?;
            verify_accepted_consumer_sample(
                &deps.call_deps,
                &declaration,
                PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
                PublisherProofCallParams {
                    identifier: params.identifier,
                    plan_params,
                },
                PublisherProofCallPayload {
                    idempotency_key: payload.idempotency_key,
                    evidence: regression,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        // 2. Accepted forms and declared bounds (MIN_PROOF_VALIDITY_WINDOW_SECONDS and max_supported_validity_window_seconds)
        for (form_index, &evidence_form) in declaration.accepted_evidence_forms().iter().enumerate()
        {
            let plan_params = plan_params_for_form(&declaration, evidence_form, max_window)
                .map_err(|_| PublisherProofContractError::AcceptedFormRejected {
                    check: PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
                    evidence_form,
                    disposition: PublisherProofDisposition::ValueRefusal,
                })?;
            let samples = materialize_proptest_samples(
                arb_publisher_proof_evidence_product_for_form(evidence_form),
                params.samples_per_form,
                derived_seed(params.seed, 0x21, form_index),
            );
            for sample in samples {
                verify_accepted_consumer_sample(
                    &deps.call_deps,
                    &declaration,
                    PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
                    PublisherProofCallParams {
                        identifier: params.identifier,
                        plan_params,
                    },
                    PublisherProofCallPayload {
                        idempotency_key: payload.idempotency_key,
                        evidence: sample,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }

            let bound_evidence = build_publisher_proof_evidence_product(
                PublisherProofEvidenceConstructorParamsOverrides {
                    form_descriptor: Some(evidence_form),
                    view: None,
                },
            );
            for bound_window in [MIN_PROOF_VALIDITY_WINDOW_SECONDS, max_window] {
                let bound_plan = plan_params_for_form(&declaration, evidence_form, bound_window)
                    .map_err(|_| PublisherProofContractError::AcceptedFormRejected {
                        check: PublisherProofContractCheck::ConsumerDeclaredBoundAdmitted,
                        evidence_form,
                        disposition: PublisherProofDisposition::ValueRefusal,
                    })?;
                verify_accepted_consumer_sample(
                    &deps.call_deps,
                    &declaration,
                    PublisherProofContractCheck::ConsumerDeclaredBoundAdmitted,
                    PublisherProofCallParams {
                        identifier: params.identifier,
                        plan_params: bound_plan,
                    },
                    PublisherProofCallPayload {
                        idempotency_key: payload.idempotency_key,
                        evidence: bound_evidence.clone(),
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }

            forms_verified = forms_verified.saturating_add(1);
        }

        // 3. Unaccepted variants, cross-purpose/posture, cross-principal, strength, and provenance-precedence refusals
        cases_verified = cases_verified.saturating_add(
            run_unaccepted_and_policy_refusals(
                &deps.call_deps,
                &port,
                &declaration,
                params.identifier,
                payload.idempotency_key,
                base_accepted_form,
            )
            .await?,
        );

        // 4. Out-of-bound validity window refusals
        cases_verified = cases_verified.saturating_add(
            run_out_of_bound_refusals(
                &deps.call_deps,
                &port,
                &declaration,
                params.identifier,
                payload.idempotency_key,
                base_accepted_form,
            )
            .await?,
        );

        // 5. Replay persisted malformed regressions ahead of shrinking generated malformed samples
        for malformed in payload.persisted_malformed_regressions {
            if !declaration.accepts_evidence_form(malformed.form_descriptor()) {
                continue;
            }
            verify_malformed_evidence_case(
                &deps.call_deps,
                &declaration,
                params.identifier,
                payload.idempotency_key,
                malformed,
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for (form_index, &evidence_form) in declaration.accepted_evidence_forms().iter().enumerate()
        {
            let malformed_samples = materialize_proptest_samples(
                arb_malformed_publisher_proof_evidence_product(evidence_form),
                params.malformed_samples_per_form,
                derived_seed(params.seed, 0x31, form_index),
            );
            for malformed in malformed_samples {
                verify_malformed_evidence_case(
                    &deps.call_deps,
                    &declaration,
                    params.identifier,
                    payload.idempotency_key,
                    malformed,
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        Ok(PublisherProofContractSuccessReturn {
            identifier: params.identifier,
            cases_verified,
            forms_verified,
        })
    })
}

const _: RunPublisherProofConsumerContractFn = run_publisher_proof_consumer_contract;
