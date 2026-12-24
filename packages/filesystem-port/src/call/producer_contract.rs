//! Reusable `test-support` producer contract runner [`run_filesystem_producer_contract`] verifying `Fresh` and eligible `ResumeByKey` output conformance across [`super::call_filesystem`].

#![allow(clippy::expect_used)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{DeploymentIdReceiptParams, PrincipalIdReceiptParams};

use crate::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, accept_filesystem_stage,
};
use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemStagePlanParams,
};
use crate::port::{
    CompensableRollbackMode, FilesystemInvocationEnvelope, FilesystemOperationOutput,
    FilesystemOutput, FilesystemResumeInput, FilesystemResumeInputParams,
    FilesystemResumeOperationDirective, FilesystemTargetPath, FilesystemTargetPathSpec,
    arb_filesystem_fresh_input_for_plan, arb_filesystem_resume_input_for_plan,
};

use super::contract_shared::{
    build_merkle_product_for_root, deterministic_call_payload, normalize_and_align_fresh_input,
    plan_aligned_acceptance_payload,
};
use super::dispatch::call_filesystem;
use super::interface::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemContractCheckKind,
    FilesystemProducerContractError, FilesystemProducerContractFuture,
    FilesystemProducerContractParams, FilesystemProducerContractPayload,
    FilesystemProducerContractSuccessReturn, MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
    MAX_FILESYSTEM_CONTRACT_STAGE_PLANS, MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
};
use super::interface_contract::{
    InternalProducerFreshSamplesReturn, InternalProducerResumeSamplesReturn,
    InternalProducerUnitReturn,
};
use super::pre_dispatch_and_audit::audit_emitted_output;

fn derive_plan_seed(base_seed: [u8; 32], plan_index: usize, salt: u8) -> [u8; 32] {
    let mut derived = base_seed;
    let idx_bytes = (u64::try_from(plan_index).unwrap_or(0_u64)).to_le_bytes();
    for (pos, &b) in idx_bytes.iter().enumerate() {
        if let Some(slot) = derived.get_mut(pos) {
            *slot ^= b;
        }
    }
    if let Some(last) = derived.get_mut(31) {
        *last ^= salt;
    }
    derived
}

fn sample_producer_fresh_batch(
    plan_params: FilesystemStagePlanParams,
    sample_case_count: u32,
    seed: [u8; 32],
) -> InternalProducerFreshSamplesReturn {
    let config = Config {
        cases: sample_case_count,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    let strategy = arb_filesystem_fresh_input_for_plan(plan_params);
    let capacity = usize::try_from(sample_case_count).unwrap_or(0_usize);
    let mut samples = Vec::with_capacity(capacity);
    for _ in 0..sample_case_count {
        let tree = strategy.new_tree(&mut runner).map_err(|reason| {
            Box::new(FilesystemProducerContractError::StrategyGeneration {
                check_kind: FilesystemContractCheckKind::FreshProducerConformance,
                reason: reason.to_string(),
            })
        })?;
        samples.push(normalize_and_align_fresh_input(plan_params, tree.current()));
    }
    Ok(samples)
}

fn sample_producer_resume_templates(
    plan_params: FilesystemStagePlanParams,
    sample_case_count: u32,
    seed: [u8; 32],
) -> InternalProducerResumeSamplesReturn {
    let config = Config {
        cases: sample_case_count,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    let strategy = arb_filesystem_resume_input_for_plan(plan_params);
    let capacity = usize::try_from(sample_case_count).unwrap_or(0_usize);
    let mut templates = Vec::with_capacity(capacity);
    for _ in 0..sample_case_count {
        let tree = strategy.new_tree(&mut runner).map_err(|reason| {
            Box::new(FilesystemProducerContractError::StrategyGeneration {
                check_kind: FilesystemContractCheckKind::ResumeProducerConformance,
                reason: reason.to_string(),
            })
        })?;
        templates.push(tree.current());
    }
    Ok(templates)
}

fn plan_is_eligible_for_producer_resume(plan_params: FilesystemStagePlanParams) -> bool {
    if !plan_params.effect_declaration().is_irreversible() {
        return false;
    }
    match plan_params.operation_kind() {
        FilesystemOperationKind::EnsureScopedDirectory
        | FilesystemOperationKind::FinalizeProvisionalWrite
        | FilesystemOperationKind::CompensateProvisionalWrite
        | FilesystemOperationKind::RemoveScopedEntry => true,
        FilesystemOperationKind::AtomicTempThenRenameWrite => plan_params
            .expected_input_forms()
            .atomic_write_form()
            .is_some_and(|wf| {
                wf.replacement_policy() == AtomicTargetReplacementPolicy::CreateOrIdempotentMatch
            }),
        FilesystemOperationKind::ReadCommittedEntry => false,
    }
}

fn align_resume_with_fresh_commit(
    plan_params: FilesystemStagePlanParams,
    template: FilesystemResumeInput,
    fresh_target_path: &FilesystemTargetPath,
    fresh_output: &FilesystemOutput,
) -> FilesystemResumeInput {
    let target_path = fresh_target_path.clone();
    let principal_permission = plan_params
        .expected_input_forms()
        .principal_permission_form();
    let optional_merkle_root = match plan_params.expected_input_forms().merkle_root_form() {
        None => None,
        Some(merkle_form) => match target_path.spec() {
            FilesystemTargetPathSpec::ContentAddressedMerkle { merkle_root, .. } => {
                Some(build_merkle_product_for_root(merkle_form, *merkle_root))
            }
            FilesystemTargetPathSpec::RootDirectory { .. }
            | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
            | FilesystemTargetPathSpec::IdentityPartitioned { .. }
            | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => {
                template.optional_merkle_root().cloned()
            }
        },
    };

    let directive = match template.directive() {
        FilesystemResumeOperationDirective::AtomicWrite {
            prior_staging_key,
            replacement_policy,
            settled_output_custody,
            optional_expected_byte_length,
        } => match fresh_output.detail() {
            FilesystemOperationOutput::AtomicWriteCommitted(write_out) => {
                FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key: write_out.staging_key().clone(),
                    replacement_policy: *replacement_policy,
                    settled_output_custody: *settled_output_custody,
                    optional_expected_byte_length: Some(write_out.committed_byte_length()),
                }
            }
            FilesystemOperationOutput::DirectoryEnsured { .. }
            | FilesystemOperationOutput::ReadEntry(_)
            | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
            | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
            | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
                FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key: prior_staging_key.clone(),
                    replacement_policy: *replacement_policy,
                    settled_output_custody: *settled_output_custody,
                    optional_expected_byte_length: *optional_expected_byte_length,
                }
            }
        },
        FilesystemResumeOperationDirective::CompensateProvisional {
            provisional_staging_key,
            rollback_mode: _,
        } => FilesystemResumeOperationDirective::CompensateProvisional {
            provisional_staging_key: provisional_staging_key.clone(),
            rollback_mode: CompensableRollbackMode::RemoveNewlyCreatedTarget,
        },
        FilesystemResumeOperationDirective::EnsureDirectory => {
            FilesystemResumeOperationDirective::EnsureDirectory
        }
        FilesystemResumeOperationDirective::FinalizeProvisional {
            provisional_staging_key,
        } => FilesystemResumeOperationDirective::FinalizeProvisional {
            provisional_staging_key: provisional_staging_key.clone(),
        },
        FilesystemResumeOperationDirective::RemoveEntry => {
            FilesystemResumeOperationDirective::RemoveEntry
        }
    };

    FilesystemResumeInput::try_new(FilesystemResumeInputParams {
        directive,
        target_path,
        principal_permission,
        optional_merkle_root,
    })
    .expect("aligned producer ResumeByKey input satisfies FilesystemResumeInput::try_new")
}

fn verify_emitted_output_conformance(
    check_kind: FilesystemContractCheckKind,
    expected_form: FilesystemOutputFormDescriptor,
    output: &FilesystemOutput,
) -> InternalProducerUnitReturn {
    let violation = || {
        Box::new(
            FilesystemProducerContractError::OutputConformanceViolation {
                check_kind,
                expected_form,
                actual_form: output.output_form(),
            },
        )
    };
    if output.output_form() != expected_form
        || output.target_path().path_form_descriptor() != expected_form.committed_path_form()
        || output.applied_permission() != expected_form.applied_permission_form()
        || audit_emitted_output(expected_form, output).is_some()
    {
        return Err(violation());
    }
    if let FilesystemTargetPathSpec::IdentityPartitioned {
        principal_id,
        optional_deployment_id,
        ..
    } = output.target_path().spec()
    {
        if principal_id
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: principal_id.form_descriptor(),
            })
            .is_err()
        {
            return Err(violation());
        }
        if let Some(dep_id) = optional_deployment_id
            && dep_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_id.form_descriptor(),
                })
                .is_err()
        {
            return Err(violation());
        }
    }
    Ok(())
}

/// Reusable `test-support` producer contract runner executing deterministic seeded `Fresh` and eligible `ResumeByKey` envelopes across [`super::call_filesystem`] and verifying emitted [`FilesystemOutput`] conformance.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-PRODUCER-CONTRACT-ALL-PLANS-CONFORMANT
/// // Contract: run_filesystem_producer_contract executes seeded Fresh and eligible ResumeByKey envelopes for admitted stage plans and returns verified case tallies.
/// // Arrange: default ConfigurationStore FilesystemDeclaration, ConformantEcho MockFilesystemPort, and EnsureScopedDirectory stage plan at sample_case_count == 2.
/// // Act: invoke run_filesystem_producer_contract and poll the returned sendable future.
/// // Assert: resolves to Ok(FilesystemProducerContractSuccessReturn { verified_fresh_cases: 2, verified_resume_cases: 2 }).
/// use std::task::{Context, Poll, Waker};
/// use filesystem_port::call::{
///     FilesystemProducerContractParamsOverrides, FilesystemProducerContractPayloadOverrides,
///     FilesystemProducerContractSuccessReturn, build_call_filesystem_deps,
///     build_filesystem_producer_contract_params, build_filesystem_producer_contract_payload,
///     build_mock_filesystem_port, run_filesystem_producer_contract,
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
/// let params = build_filesystem_producer_contract_params(
///     FilesystemProducerContractParamsOverrides {
///         sample_case_count: Some(2),
///         ..Default::default()
///     },
/// );
/// let payload = build_filesystem_producer_contract_payload(
///     FilesystemProducerContractPayloadOverrides {
///         admitted_stage_plans: Some(vec![dir_plan]),
///     },
/// );
///
/// // Act
/// let mut fut = run_filesystem_producer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     polled,
///     Poll::Ready(Ok(FilesystemProducerContractSuccessReturn {
///         verified_fresh_cases: 2,
///         verified_resume_cases: 2,
///     }))
/// );
/// ```
pub fn run_filesystem_producer_contract<'a, 'port>(
    deps: &'a CallFilesystemDeps<'port>,
    params: FilesystemProducerContractParams,
    payload: FilesystemProducerContractPayload,
) -> FilesystemProducerContractFuture<'a> {
    Box::pin(async move {
        let Some(&binding) = deps.members.get(&params.identifier) else {
            return Err(FilesystemProducerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        };
        if binding.declaration.identifier() != params.identifier {
            return Err(FilesystemProducerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        }
        if !(MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES)
            .contains(&params.sample_case_count)
        {
            return Err(
                FilesystemProducerContractError::SampleCaseCountOutOfBounds {
                    actual_count: params.sample_case_count,
                    min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                    max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                },
            );
        }
        if payload.admitted_stage_plans.is_empty() {
            return Err(FilesystemProducerContractError::EmptyAdmittedStagePlans);
        }
        let plan_count = payload.admitted_stage_plans.len();
        if plan_count > MAX_FILESYSTEM_CONTRACT_STAGE_PLANS {
            return Err(
                FilesystemProducerContractError::StagePlanCountExceedsMaximum {
                    actual_count: plan_count,
                    max_count: MAX_FILESYSTEM_CONTRACT_STAGE_PLANS,
                },
            );
        }

        let mut expected_forms = Vec::with_capacity(plan_count);
        for &plan_params in &payload.admitted_stage_plans {
            let accept_payload = plan_aligned_acceptance_payload(plan_params);
            let output_form = accept_filesystem_stage(
                &AcceptFilesystemStageDeps,
                AcceptFilesystemStageParams {
                    declaration: binding.declaration,
                    plan_params,
                },
                accept_payload,
            )
            .map_err(|refusal| {
                FilesystemProducerContractError::PlanNotAdmittedByDeclaration {
                    plan_params,
                    refusal,
                }
            })?;
            expected_forms.push((plan_params, output_form));
        }

        let mut verified_fresh_cases = 0_u32;
        let mut verified_resume_cases = 0_u32;
        let mut sequence_tag = 1_u64;

        for (plan_index, (plan_params, expected_form)) in expected_forms.into_iter().enumerate() {
            let fresh_seed = derive_plan_seed(params.deterministic_seed, plan_index, 0x11_u8);
            let fresh_samples =
                sample_producer_fresh_batch(plan_params, params.sample_case_count, fresh_seed)
                    .map_err(|err| *err)?;
            let resume_eligible = plan_is_eligible_for_producer_resume(plan_params);
            let mut resume_templates = if resume_eligible {
                let resume_seed = derive_plan_seed(params.deterministic_seed, plan_index, 0x22_u8);
                sample_producer_resume_templates(plan_params, params.sample_case_count, resume_seed)
                    .map_err(|err| *err)?
                    .into_iter()
            } else {
                Vec::new().into_iter()
            };

            for fresh_input in fresh_samples {
                let fresh_target_path = fresh_input.target_path().clone();
                let fresh_payload = deterministic_call_payload(
                    params.deterministic_seed,
                    plan_params,
                    sequence_tag,
                    FilesystemInvocationEnvelope::Fresh(fresh_input),
                );
                sequence_tag = sequence_tag.saturating_add(1);

                let fresh_output = call_filesystem(
                    deps,
                    FilesystemCallParams {
                        identifier: params.identifier,
                        plan_params,
                    },
                    fresh_payload,
                )
                .await
                .map_err(|error| {
                    FilesystemProducerContractError::UnexpectedCallFailure {
                        check_kind: FilesystemContractCheckKind::FreshProducerConformance,
                        plan_params,
                        error: Box::new(error),
                    }
                })?;

                verify_emitted_output_conformance(
                    FilesystemContractCheckKind::FreshProducerConformance,
                    expected_form,
                    &fresh_output,
                )
                .map_err(|err| *err)?;
                verified_fresh_cases = verified_fresh_cases
                    .checked_add(1)
                    .ok_or(FilesystemProducerContractError::CaseCounterOverflow)?;

                if resume_eligible && let Some(template) = resume_templates.next() {
                    let resume_input = align_resume_with_fresh_commit(
                        plan_params,
                        template,
                        &fresh_target_path,
                        &fresh_output,
                    );
                    let resume_payload = deterministic_call_payload(
                        params.deterministic_seed,
                        plan_params,
                        sequence_tag,
                        FilesystemInvocationEnvelope::ResumeByKey(resume_input),
                    );
                    sequence_tag = sequence_tag.saturating_add(1);

                    let resume_output = call_filesystem(
                        deps,
                        FilesystemCallParams {
                            identifier: params.identifier,
                            plan_params,
                        },
                        resume_payload,
                    )
                    .await
                    .map_err(|error| {
                        FilesystemProducerContractError::UnexpectedCallFailure {
                            check_kind: FilesystemContractCheckKind::ResumeProducerConformance,
                            plan_params,
                            error: Box::new(error),
                        }
                    })?;

                    verify_emitted_output_conformance(
                        FilesystemContractCheckKind::ResumeProducerConformance,
                        expected_form,
                        &resume_output,
                    )
                    .map_err(|err| *err)?;
                    verified_resume_cases = verified_resume_cases
                        .checked_add(1)
                        .ok_or(FilesystemProducerContractError::CaseCounterOverflow)?;
                }
            }
        }

        Ok(FilesystemProducerContractSuccessReturn {
            verified_fresh_cases,
            verified_resume_cases,
        })
    })
}
