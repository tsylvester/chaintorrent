//! Reusable `test-support` consumer contract runner [`run_filesystem_consumer_contract`] exercising [`super::call_filesystem`] and direct [`crate::port::IFilesystemPort::invoke`] across accepted forms, unaccepted closed descriptors, declared bounds, malformed product encodings, cross-slot value disagreements, and move-only single-use recovery.

#![allow(clippy::expect_used)]

use crate::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, accept_filesystem_stage,
};
use crate::declaration::FilesystemStagePlanParams;
use crate::port::{
    FilesystemInvocationEnvelope, FilesystemPortCallParams, arb_filesystem_fresh_input_for_plan,
};

use super::consumer_contract_boundary_probes::{
    BoundaryCheckContext, run_consumer_boundary_checks,
};
use super::consumer_contract_bounds::build_unaccepted_descriptor_probes;
use super::consumer_contract_malformed::{
    MalformedCheckContext, derive_consumer_seed, run_consumer_malformed_and_mismatch_checks,
    sample_seeded_strategy,
};
use super::contract_shared::{
    deterministic_call_payload, duplicate_fresh_input, normalize_and_align_fresh_input,
    plan_aligned_acceptance_payload, verify_consumer_refusal_probe,
};
use super::dispatch::call_filesystem;
use super::interface::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemConsumerContractError,
    FilesystemConsumerContractFuture, FilesystemConsumerContractParams,
    FilesystemConsumerContractPayload, FilesystemConsumerContractSuccessReturn,
    FilesystemContractCheckKind, MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
    MAX_FILESYSTEM_CONTRACT_STAGE_PLANS, MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
};
use super::interface_contract::InternalConsumerFreshSamplesReturn;

fn sample_consumer_fresh_batch(
    plan_params: FilesystemStagePlanParams,
    count: u32,
    seed: [u8; 32],
) -> InternalConsumerFreshSamplesReturn {
    let raw_samples = sample_seeded_strategy(
        arb_filesystem_fresh_input_for_plan(plan_params),
        count,
        seed,
        FilesystemContractCheckKind::StagePlanAdmission,
    )?;
    Ok(raw_samples
        .into_iter()
        .map(|raw| normalize_and_align_fresh_input(plan_params, raw))
        .collect())
}

/// Reusable `test-support` consumer contract runner exercising both [`super::call_filesystem`] and direct [`crate::port::IFilesystemPort::invoke`] across accepted form combinations, unaccepted closed form descriptors, declared lower/upper/outside bounds, malformed canonical product encodings, cross-slot decoded-value disagreements, `ValueRefusal` classifications, and lossless single-use move recovery.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v3, PR-04@v3, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-CONFORMANT@v2
/// // Contract: run_filesystem_consumer_contract verifies accepted inputs, unaccepted closed descriptor refusals, boundary probes (including MIN_FILESYSTEM_CALL_DEADLINE_MILLIS admission), and single-use recovery across call_filesystem and direct IFilesystemPort::invoke.
/// // Arrange: default ConfigurationStore FilesystemDeclaration, ConformantEcho MockFilesystemPort, and EnsureScopedDirectory stage plan at sample_case_count == 2.
/// // Act: invoke run_filesystem_consumer_contract and poll the returned sendable future.
/// // Assert: resolves to Ok(FilesystemConsumerContractSuccessReturn) with positive accepted, unaccepted-descriptor, and boundary tallies.
/// use std::task::{Context, Poll, Waker};
/// use filesystem_port::call::{
///     FilesystemConsumerContractParamsOverrides, FilesystemConsumerContractPayloadOverrides,
///     build_call_filesystem_deps, build_filesystem_consumer_contract_params,
///     build_filesystem_consumer_contract_payload, build_mock_filesystem_port,
///     run_filesystem_consumer_contract,
/// };
/// use filesystem_port::declaration::{
///     FilesystemOperationKind, FilesystemStagePlanParamsOverrides,
///     build_filesystem_declaration, build_filesystem_stage_plan_params,
/// };
/// use filesystem_port::port::SharedFilesystemPortRef;
///
/// // Arrange
/// let declaration = build_filesystem_declaration(Default::default());
/// let mock_port = build_mock_filesystem_port(Default::default());
/// let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
/// let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
/// let dir_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
///     operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
///     ..Default::default()
/// });
/// let params = build_filesystem_consumer_contract_params(
///     FilesystemConsumerContractParamsOverrides {
///         sample_case_count: Some(2),
///         ..Default::default()
///     },
/// );
/// let payload = build_filesystem_consumer_contract_payload(
///     FilesystemConsumerContractPayloadOverrides {
///         admitted_stage_plans: Some(vec![dir_plan]),
///     },
/// );
///
/// // Act
/// let mut fut = run_filesystem_consumer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert!(matches!(polled, Poll::Ready(Ok(_))));
/// if let Poll::Ready(Ok(summary)) = polled {
///     assert_eq!(summary.verified_accepted_cases, 4);
///     assert!(summary.verified_unaccepted_descriptor_refusals > 0);
///     assert!(summary.verified_boundary_cases > 0);
/// }
/// ```
pub fn run_filesystem_consumer_contract<'a, 'port>(
    deps: &'a CallFilesystemDeps<'port>,
    params: FilesystemConsumerContractParams,
    payload: FilesystemConsumerContractPayload,
) -> FilesystemConsumerContractFuture<'a> {
    Box::pin(async move {
        let Some(&binding) = deps.members.get(&params.identifier) else {
            return Err(FilesystemConsumerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        };
        if binding.declaration.identifier() != params.identifier {
            return Err(FilesystemConsumerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        }
        if !(MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES)
            .contains(&params.sample_case_count)
        {
            return Err(
                FilesystemConsumerContractError::SampleCaseCountOutOfBounds {
                    actual_count: params.sample_case_count,
                    min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                    max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                },
            );
        }
        if payload.admitted_stage_plans.is_empty() {
            return Err(FilesystemConsumerContractError::EmptyAdmittedStagePlans);
        }
        let plan_count = payload.admitted_stage_plans.len();
        if plan_count > MAX_FILESYSTEM_CONTRACT_STAGE_PLANS {
            return Err(
                FilesystemConsumerContractError::StagePlanCountExceedsMaximum {
                    actual_count: plan_count,
                    max_count: MAX_FILESYSTEM_CONTRACT_STAGE_PLANS,
                },
            );
        }

        for &plan_params in &payload.admitted_stage_plans {
            let accept_payload = plan_aligned_acceptance_payload(plan_params);
            accept_filesystem_stage(
                &AcceptFilesystemStageDeps,
                AcceptFilesystemStageParams {
                    declaration: binding.declaration,
                    plan_params,
                },
                accept_payload,
            )
            .map_err(|refusal| {
                FilesystemConsumerContractError::PlanNotAdmittedByDeclaration {
                    plan_params,
                    refusal,
                }
            })?;
        }

        let mut verified_accepted_cases = 0_u32;
        let mut verified_unaccepted_descriptor_refusals = 0_u32;
        let mut verified_boundary_cases = 0_u32;
        let mut verified_malformed_value_refusals = 0_u32;
        let mut sequence_tag = 1_u64;

        for (plan_index, plan_params) in payload.admitted_stage_plans.into_iter().enumerate() {
            let accepted_samples = sample_consumer_fresh_batch(
                plan_params,
                params.sample_case_count,
                derive_consumer_seed(params.deterministic_seed, plan_index, 0x31_u8),
            )
            .map_err(|err| *err)?;
            let base_fresh = duplicate_fresh_input(&accepted_samples[0]);

            // 1. Accepted multi-input form combinations across call_filesystem and direct IFilesystemPort::invoke.
            for sample in accepted_samples {
                let direct_sample = duplicate_fresh_input(&sample);
                let tag_a = sequence_tag;
                sequence_tag = sequence_tag.saturating_add(1);
                let tag_b = sequence_tag;
                sequence_tag = sequence_tag.saturating_add(1);

                call_filesystem(
                    deps,
                    FilesystemCallParams {
                        identifier: params.identifier,
                        plan_params,
                    },
                    deterministic_call_payload(
                        params.deterministic_seed,
                        plan_params,
                        tag_a,
                        FilesystemInvocationEnvelope::Fresh(sample),
                    ),
                )
                .await
                .map_err(|error| {
                    FilesystemConsumerContractError::AcceptedInputRejected {
                        check_kind: FilesystemContractCheckKind::StagePlanAdmission,
                        plan_params,
                        error: Box::new(error),
                    }
                })?;
                verified_accepted_cases = verified_accepted_cases
                    .checked_add(1)
                    .ok_or(FilesystemConsumerContractError::CaseCounterOverflow)?;

                binding
                    .port
                    .invoke(
                        FilesystemPortCallParams { plan_params },
                        deterministic_call_payload(
                            params.deterministic_seed,
                            plan_params,
                            tag_b,
                            FilesystemInvocationEnvelope::Fresh(direct_sample),
                        ),
                    )
                    .await
                    .map_err(
                        |error| FilesystemConsumerContractError::AcceptedInputRejected {
                            check_kind: FilesystemContractCheckKind::StagePlanAdmission,
                            plan_params,
                            error: Box::new(error),
                        },
                    )?;
                verified_accepted_cases = verified_accepted_cases
                    .checked_add(1)
                    .ok_or(FilesystemConsumerContractError::CaseCounterOverflow)?;
            }

            // 2. Unaccepted closed form-descriptor refusals + ValueRefusal + single-use recovery.
            let unaccepted_probes = build_unaccepted_descriptor_probes(
                params.deterministic_seed,
                &mut sequence_tag,
                binding.declaration,
                plan_params,
                &base_fresh,
            );
            for probe in unaccepted_probes {
                let delta =
                    verify_consumer_refusal_probe(deps, params.identifier, binding.port, probe)
                        .await
                        .map_err(|err| *err)?;
                verified_unaccepted_descriptor_refusals = verified_unaccepted_descriptor_refusals
                    .checked_add(delta)
                    .ok_or(FilesystemConsumerContractError::CaseCounterOverflow)?;
            }

            // 3. At-declared-bound acceptance and just-outside-declared-bound ValueRefusal + recovery.
            let boundary_delta = run_consumer_boundary_checks(
                BoundaryCheckContext {
                    deps,
                    identifier: params.identifier,
                    declaration: binding.declaration,
                    port: binding.port,
                    seed: params.deterministic_seed,
                    plan_params,
                    base_fresh: &base_fresh,
                },
                &mut sequence_tag,
            )
            .await
            .map_err(|err| *err)?;
            verified_boundary_cases = verified_boundary_cases
                .checked_add(boundary_delta)
                .ok_or(FilesystemConsumerContractError::CaseCounterOverflow)?;

            // 4. Malformed canonical product encodings and cross-slot decoded-value disagreements.
            let malformed_delta = run_consumer_malformed_and_mismatch_checks(
                MalformedCheckContext {
                    deps,
                    identifier: params.identifier,
                    port: binding.port,
                    seed: params.deterministic_seed,
                    plan_index,
                    sample_case_count: params.sample_case_count,
                    plan_params,
                    base_fresh: &base_fresh,
                },
                &mut sequence_tag,
            )
            .await
            .map_err(|err| *err)?;
            verified_malformed_value_refusals = verified_malformed_value_refusals
                .checked_add(malformed_delta)
                .ok_or(FilesystemConsumerContractError::CaseCounterOverflow)?;
        }

        Ok(FilesystemConsumerContractSuccessReturn {
            verified_accepted_cases,
            verified_unaccepted_descriptor_refusals,
            verified_boundary_cases,
            verified_malformed_value_refusals,
        })
    })
}
