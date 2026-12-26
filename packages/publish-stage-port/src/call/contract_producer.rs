//! Reusable `#[cfg(any(test, feature = "test-support"))]` producer-contract test runner [`run_publish_stage_producer_contract`] verifying member outputs against `protocol-products` receipt decoders (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).

use protocol_products::compatibility_suite::ReleaseCompatibilitySetProduct;

use crate::port::{PublishInvocationEnvelope, PublishStageInput, PublishStageOutput};

use super::contract_producer_verify::{
    verify_bootstrap_closure_output, verify_derive_keys_output, verify_publish_deployment_output,
    verify_set_pricing_and_mint_output,
};
use super::interface::PublishStageCallParams;
use super::interface_contract::{
    PublishStageProducerContractDeps, PublishStageProducerContractErrorReturn,
    PublishStageProducerContractFuture, PublishStageProducerContractParams,
    PublishStageProducerContractPayload, PublishStageProducerContractSuccessReturn,
};

fn capture_release_set(
    envelope: &PublishInvocationEnvelope,
) -> Option<ReleaseCompatibilitySetProduct> {
    match envelope {
        PublishInvocationEnvelope::Fresh(PublishStageInput::PublishDeployment(pub_in)) => {
            Some(pub_in.release_compatibility_set.clone())
        }
        PublishInvocationEnvelope::Fresh(PublishStageInput::BootstrapDependencyClosure(
            boot_in,
        )) => Some(boot_in.release_compatibility_set.clone()),
        PublishInvocationEnvelope::Fresh(
            PublishStageInput::DerivePublisherKeys(_)
            | PublishStageInput::SetDynamicPricingAndMint(_),
        )
        | PublishInvocationEnvelope::ResumeByKey => None,
    }
}

/// Reusable `test-support` producer-contract runner verifying every accepted case through admission, [`super::call_publish_stage`], operation alignment, and owning `protocol-products` receipt decoders (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01@v3, CR-05@v3, LC-03@v3, LI-01@v3, R10@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-CASES, BRANCH-PRODUCER-CONTRACT-MEMBER-NOT-REGISTERED
/// // Contract: run_publish_stage_producer_contract refuses an empty case list with EmptyCaseList and an unregistered member with MemberNotRegistered.
/// // Arrange: an empty PublishStageCallDeps, producer contract deps, and both an empty and a non-empty payload.
/// // Act: poll run_publish_stage_producer_contract on both payloads.
/// // Assert: empty payload returns EmptyCaseList; non-empty payload against empty deps returns MemberNotRegistered { ExplicitPublisher }.
/// # #[cfg(feature = "test-support")]
/// # fn run() {
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use publish_stage_port::call::{
///     PublishStageCallDepsOverrides, PublishStageProducerContractDepsOverrides,
///     PublishStageProducerContractErrorReturn, PublishStageProducerContractParamsOverrides,
///     PublishStageProducerContractPayloadOverrides, build_publish_stage_call_deps,
///     build_publish_stage_producer_contract_deps, build_publish_stage_producer_contract_params,
///     build_publish_stage_producer_contract_payload, run_publish_stage_producer_contract,
/// };
/// use publish_stage_port::declaration::PublishStageIdentifier;
///
/// // Arrange
/// let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides::default());
/// let deps = build_publish_stage_producer_contract_deps(
///     &call_deps,
///     PublishStageProducerContractDepsOverrides::default(),
/// );
/// let params = build_publish_stage_producer_contract_params(
///     PublishStageProducerContractParamsOverrides::default(),
/// );
/// let empty_payload = build_publish_stage_producer_contract_payload(
///     PublishStageProducerContractPayloadOverrides {
///         cases: Some(Vec::new()),
///     },
/// );
/// let non_empty_payload = build_publish_stage_producer_contract_payload(
///     PublishStageProducerContractPayloadOverrides::default(),
/// );
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut empty_fut = run_publish_stage_producer_contract(&deps, params, empty_payload);
/// let empty_res = match empty_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("empty case refusal resolves immediately"),
/// };
/// let mut missing_fut = run_publish_stage_producer_contract(&deps, params, non_empty_payload);
/// let missing_res = match missing_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("missing member refusal resolves immediately"),
/// };
///
/// // Assert
/// assert_eq!(empty_res, Err(PublishStageProducerContractErrorReturn::EmptyCaseList));
/// assert_eq!(
///     missing_res,
///     Err(PublishStageProducerContractErrorReturn::MemberNotRegistered {
///         identifier: PublishStageIdentifier::ExplicitPublisher,
///     })
/// );
/// # }
/// # #[cfg(feature = "test-support")]
/// # run();
/// ```
pub fn run_publish_stage_producer_contract<'a>(
    deps: &'a PublishStageProducerContractDeps<'a>,
    params: PublishStageProducerContractParams,
    payload: PublishStageProducerContractPayload,
) -> PublishStageProducerContractFuture<'a> {
    Box::pin(async move {
        if payload.cases.is_empty() {
            return Err(PublishStageProducerContractErrorReturn::EmptyCaseList);
        }
        let Some(binding) = deps.call_deps.members.get(&params.identifier) else {
            return Err(
                PublishStageProducerContractErrorReturn::MemberNotRegistered {
                    identifier: params.identifier,
                },
            );
        };
        let mut verified_output_forms = Vec::with_capacity(payload.cases.len());
        for (case_index, case) in payload.cases.into_iter().enumerate() {
            let expected_output_forms = (deps.call_deps.admit_composition)(
                &binding.declaration,
                &case.plan_params,
                &case.input_forms,
            )
            .map_err(|refusal| {
                PublishStageProducerContractErrorReturn::CaseAdmissionRefused {
                    case_index,
                    refusal,
                }
            })?;
            let captured_release_set = capture_release_set(&case.payload.envelope);
            let call_params = PublishStageCallParams {
                identifier: params.identifier,
                plan_params: case.plan_params,
                input_forms: case.input_forms,
            };
            let output = (deps.call_publish_stage)(deps.call_deps, call_params, case.payload)
                .await
                .map_err(
                    |error| PublishStageProducerContractErrorReturn::InvocationFailed {
                        case_index,
                        operation: error.operation(),
                        disposition: error.disposition(),
                        refusal_detail: error.refusal_detail().cloned(),
                        has_member_source: error.has_member_source(),
                    },
                )?;
            let expected_operation = case.plan_params.operation();
            let actual_operation = output.operation();
            if actual_operation != expected_operation {
                return Err(
                    PublishStageProducerContractErrorReturn::OutputOperationMismatch {
                        case_index,
                        expected_operation,
                        actual_operation,
                    },
                );
            }
            match &output {
                PublishStageOutput::DerivePublisherKeys(out) => {
                    verify_derive_keys_output(
                        case_index,
                        &case.input_forms,
                        &expected_output_forms,
                        out,
                    )?;
                }
                PublishStageOutput::PublishDeployment(out) => {
                    verify_publish_deployment_output(
                        case_index,
                        &case.input_forms,
                        &expected_output_forms,
                        captured_release_set.as_ref(),
                        out,
                    )?;
                }
                PublishStageOutput::BootstrapDependencyClosure(out) => {
                    verify_bootstrap_closure_output(
                        case_index,
                        &case.input_forms,
                        &expected_output_forms,
                        captured_release_set.as_ref(),
                        out,
                    )?;
                }
                PublishStageOutput::SetDynamicPricingAndMint(out) => {
                    verify_set_pricing_and_mint_output(
                        case_index,
                        &case.plan_params,
                        &case.input_forms,
                        &expected_output_forms,
                        out,
                    )?;
                }
            }
            verified_output_forms.push(expected_output_forms);
        }
        Ok(PublishStageProducerContractSuccessReturn {
            verified_case_count: verified_output_forms.len(),
            verified_output_forms,
        })
    })
}
