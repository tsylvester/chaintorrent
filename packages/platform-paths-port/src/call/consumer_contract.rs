//! Reusable `test-support` four-slot consumer-contract runner [`run_platform_paths_consumer_contract`] for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    arb_malformed_principal_id, arb_principal_id_for_form,
};

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use crate::declaration::{
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PlatformPathsInputForms,
    PlatformPathsPlanParameters, PlatformPathsPlanParametersConstructorParams,
    StoreRootPathByteLimit, StoreRootPathByteLimitConstructorParams,
};
use crate::port::{
    PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, arb_malformed_host_target_product,
    arb_platform_paths_discovery_input_for_forms,
};

use super::call_platform_paths;
use super::consumer_contract_phases::{
    BaselineValidCase, build_baseline_valid_case, verify_refusal_on_port_and_call,
    verify_unaccepted_descriptors_and_unselected_phase,
};
use super::contract_types::{
    admitted_path_byte_limits, build_seeded_runner, checked_increment,
    derive_execution_key_for_scope, generate_strategy_samples, host_target_form,
    replay_persisted_regressions, validate_runner_inputs, verify_emitted_output_conformance,
};
use super::interface::{
    PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload,
    PlatformPathsRegisteredMember, SinglePlatformPathsMemberDepsParams,
};
use super::interface_contract::{
    PlatformPathsConsumerContractFuture, PlatformPathsConsumerContractReport,
    PlatformPathsContractCheckStage, PlatformPathsContractRunnerDeps,
    PlatformPathsContractRunnerParams, PlatformPathsContractRunnerPayload,
    PlatformPathsContractViolation,
};

async fn verify_accepted_phase(
    registered: &PlatformPathsRegisteredMember,
    call_deps: &PlatformPathsCallDeps,
    params: PlatformPathsContractRunnerParams,
    base_execution_key: ExecutionStageIdempotencyKey,
    runner: &mut TestRunner,
) -> Result<usize, PlatformPathsContractViolation> {
    let declaration = registered.declaration();
    let member = declaration.member();
    let path_syntax = declaration.path_syntax();
    let admitted_limits = admitted_path_byte_limits(declaration.max_supported_path_bytes_u16());
    let mut accepted_samples: usize = 0;

    for &execution_scope in declaration.admitted_execution_scopes() {
        let execution_key = derive_execution_key_for_scope(
            base_execution_key,
            execution_scope,
            PlatformPathsContractCheckStage::AcceptedInputCombination,
        )?;
        for &holder_principal in declaration.accepted_principal_forms() {
            for &architecture in declaration.supported_architectures() {
                for &permission_scope in declaration.supported_permission_scopes() {
                    let host_target = host_target_form(path_syntax, architecture, permission_scope);
                    let input_forms = PlatformPathsInputForms {
                        holder_principal,
                        host_target,
                    };

                    for &max_path_bytes in &admitted_limits {
                        let plan_parameters = PlatformPathsPlanParameters::try_new(
                            PlatformPathsPlanParametersConstructorParams {
                                target_path_syntax: path_syntax,
                                target_architecture: architecture,
                                permission_scope,
                                max_path_bytes,
                            },
                        )
                        .map_err(|_| {
                            PlatformPathsContractViolation::SampleGenerationFailed {
                                stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
                            }
                        })?;

                        let expected_output_forms = accept_platform_paths(
                            &PlatformPathsAcceptanceDeps {},
                            PlatformPathsAcceptanceParams {
                                declaration: declaration.clone(),
                                plan_parameters,
                            },
                            PlatformPathsAcceptancePayload {
                                execution_scope,
                                input_forms,
                            },
                        )
                        .map_err(|refusal| {
                            PlatformPathsContractViolation::UnexpectedAcceptanceFailure { refusal }
                        })?;

                        let samples = generate_strategy_samples(
                            arb_platform_paths_discovery_input_for_forms(input_forms),
                            params.cases_per_combination,
                            runner,
                            PlatformPathsContractCheckStage::AcceptedInputCombination,
                        )?;

                        for input in samples {
                            let direct = registered
                                .port()
                                .discover(
                                    PlatformPathsPortParams { plan_parameters },
                                    PlatformPathsPortPayload {
                                        execution_key,
                                        envelope: PlatformPathsInvocationEnvelope::Fresh(
                                            input.clone(),
                                        ),
                                    },
                                )
                                .await
                                .map_err(|err| {
                                    PlatformPathsContractViolation::AcceptedCallRefused {
                                        stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
                                        member,
                                        disposition: err.disposition(),
                                    }
                                })?;
                            verify_emitted_output_conformance(
                                member,
                                &expected_output_forms,
                                &direct,
                            )?;

                            let called = call_platform_paths(
                                call_deps,
                                PlatformPathsCallParams {
                                    identifier: member,
                                    plan_parameters,
                                },
                                PlatformPathsCallPayload {
                                    execution_key,
                                    envelope: PlatformPathsInvocationEnvelope::Fresh(input),
                                },
                            )
                            .await
                            .map_err(|err| {
                                PlatformPathsContractViolation::AcceptedCallRefused {
                                    stage:
                                        PlatformPathsContractCheckStage::AcceptedInputCombination,
                                    member,
                                    disposition: err.disposition(),
                                }
                            })?;
                            verify_emitted_output_conformance(
                                member,
                                &expected_output_forms,
                                &called,
                            )?;

                            accepted_samples = checked_increment(
                                accepted_samples,
                                PlatformPathsContractCheckStage::AcceptedInputCombination,
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(accepted_samples)
}

async fn verify_bounds_phase(
    registered: &PlatformPathsRegisteredMember,
    call_deps: &PlatformPathsCallDeps,
    baseline: &BaselineValidCase,
) -> Result<usize, PlatformPathsContractViolation> {
    let decl = registered.declaration();
    let member = registered.member();
    let stage = PlatformPathsContractCheckStage::UnselectedMemberAndBoundsRefusal;
    let mut refused_bounds: usize = 0;

    let below_min = MIN_STORE_ROOT_PATH_BYTES.saturating_sub(1_u16);
    let above_max = MAX_STORE_ROOT_PATH_BYTES.saturating_add(1_u16);
    for bad_limit in [below_min, above_max] {
        if StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
            max_path_bytes: bad_limit,
        })
        .is_ok()
        {
            return Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded { stage, member });
        }
        refused_bounds = checked_increment(refused_bounds, stage)?;

        if PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
            target_path_syntax: baseline.path_syntax,
            target_architecture: baseline.architecture,
            permission_scope: baseline.permission_scope,
            max_path_bytes: bad_limit,
        })
        .is_ok()
        {
            return Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded { stage, member });
        }
        refused_bounds = checked_increment(refused_bounds, stage)?;
    }

    if let Some(above_member_max) = decl.max_supported_path_bytes_u16().checked_add(1_u16)
        && above_member_max <= MAX_STORE_ROOT_PATH_BYTES
    {
        let over_plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: baseline.path_syntax,
                target_architecture: baseline.architecture,
                permission_scope: baseline.permission_scope,
                max_path_bytes: above_member_max,
            })
            .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
        if accept_platform_paths(
            &PlatformPathsAcceptanceDeps {},
            PlatformPathsAcceptanceParams {
                declaration: decl.clone(),
                plan_parameters: over_plan,
            },
            PlatformPathsAcceptancePayload {
                execution_scope: baseline.execution_scope,
                input_forms: baseline.discovery_input.input_forms(),
            },
        )
        .is_ok()
        {
            return Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded { stage, member });
        }
        verify_refusal_on_port_and_call(
            registered,
            call_deps,
            over_plan,
            baseline.execution_key,
            baseline.discovery_input.clone(),
            stage,
            None,
        )
        .await?;
        refused_bounds = checked_increment(refused_bounds, stage)?;
    }

    Ok(refused_bounds)
}

async fn verify_malformed_phase(
    registered: &PlatformPathsRegisteredMember,
    call_deps: &PlatformPathsCallDeps,
    baseline: &BaselineValidCase,
    cases_per_combination: u16,
    runner: &mut TestRunner,
) -> Result<usize, PlatformPathsContractViolation> {
    let decl = registered.declaration();
    let stage = PlatformPathsContractCheckStage::MalformedEncodingValueRefusal;
    let mut refused_malformed: usize = 0;

    for &principal_form in decl.accepted_principal_forms() {
        let malformed_principals = generate_strategy_samples(
            arb_malformed_principal_id(principal_form),
            cases_per_combination,
            runner,
            stage,
        )?;
        for malformed_principal in malformed_principals {
            let input = PlatformPathsDiscoveryInput {
                holder_principal: malformed_principal,
                host_target: baseline.discovery_input.host_target.clone(),
            };
            verify_refusal_on_port_and_call(
                registered,
                call_deps,
                baseline.plan_parameters,
                baseline.execution_key,
                input,
                stage,
                None,
            )
            .await?;
            refused_malformed = checked_increment(refused_malformed, stage)?;
        }
    }

    let valid_principal = arb_principal_id_for_form(baseline.principal_form)
        .new_tree(runner)
        .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?
        .current();

    for &arch in decl.supported_architectures() {
        for &perm in decl.supported_permission_scopes() {
            let host_form = host_target_form(baseline.path_syntax, arch, perm);
            let plan = PlatformPathsPlanParameters::try_new(
                PlatformPathsPlanParametersConstructorParams {
                    target_path_syntax: baseline.path_syntax,
                    target_architecture: arch,
                    permission_scope: perm,
                    max_path_bytes: baseline.plan_parameters.max_path_bytes(),
                },
            )
            .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
            let malformed_hosts = generate_strategy_samples(
                arb_malformed_host_target_product(host_form),
                cases_per_combination,
                runner,
                stage,
            )?;
            for malformed_host in malformed_hosts {
                let input = PlatformPathsDiscoveryInput {
                    holder_principal: valid_principal.clone(),
                    host_target: malformed_host,
                };
                verify_refusal_on_port_and_call(
                    registered,
                    call_deps,
                    plan,
                    baseline.execution_key,
                    input,
                    stage,
                    None,
                )
                .await?;
                refused_malformed = checked_increment(refused_malformed, stage)?;
            }
        }
    }

    Ok(refused_malformed)
}

/// Executes the reusable `platform-paths-port` consumer-contract runner across accepted combinations, unaccepted closed descriptors, cross-slot mismatches, unselected members, out-of-bounds path-byte limits, and malformed encodings (`SI-03@v2`, `SI-05@v2`, `ST-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CONSUMER-CONTRACT-INVALID-RUNNER-INPUTS
/// // Contract: run_platform_paths_consumer_contract refuses empty digest_key fail-closed before invoking the registered port.
/// // Arrange: a unit-struct IPlatformPathsPort wired into PlatformPathsContractRunnerDeps and a payload with empty digest_key.
/// // Act: invoke run_platform_paths_consumer_contract and poll the future once with Waker::noop().
/// // Assert: resolves immediately to Err(PlatformPathsContractViolation::EmptyDigestKey).
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use platform_paths_port::call::{
///     PlatformPathsContractRunnerDepsOverrides, PlatformPathsContractRunnerPayloadOverrides,
///     PlatformPathsContractViolation, build_platform_paths_contract_runner_deps,
///     build_platform_paths_contract_runner_params, build_platform_paths_contract_runner_payload,
///     run_platform_paths_consumer_contract,
/// };
/// use platform_paths_port::port::{
///     IPlatformPathsPort, PlatformPathsCallFuture, PlatformPathsPortParams,
///     PlatformPathsPortPayload, build_discovered_platform_paths,
/// };
///
/// struct UnusedDocPort;
///
/// impl IPlatformPathsPort for UnusedDocPort {
///     fn discover<'a>(
///         &'a self,
///         _params: PlatformPathsPortParams,
///         _payload: PlatformPathsPortPayload,
///     ) -> PlatformPathsCallFuture<'a> {
///         Box::pin(std::future::ready(Ok(build_discovered_platform_paths(
///             Default::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let deps = build_platform_paths_contract_runner_deps(
///     Arc::new(UnusedDocPort),
///     PlatformPathsContractRunnerDepsOverrides::default(),
/// );
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut fut = run_platform_paths_consumer_contract(
///     &deps,
///     build_platform_paths_contract_runner_params(Default::default()),
///     build_platform_paths_contract_runner_payload(PlatformPathsContractRunnerPayloadOverrides {
///         digest_key: Some(Vec::new()),
///         ..Default::default()
///     }),
/// );
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     polled,
///     Poll::Ready(Err(PlatformPathsContractViolation::EmptyDigestKey))
/// );
/// ```
pub fn run_platform_paths_consumer_contract<'a>(
    deps: &'a PlatformPathsContractRunnerDeps,
    params: PlatformPathsContractRunnerParams,
    payload: PlatformPathsContractRunnerPayload,
) -> PlatformPathsConsumerContractFuture<'a> {
    Box::pin(async move {
        validate_runner_inputs(params, &payload)?;
        replay_persisted_regressions()?;

        let member = deps.registered_member.member();
        let call_deps =
            PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
                registered: deps.registered_member.clone(),
            });
        let mut runner = build_seeded_runner(params.deterministic_seed);
        let accepted_samples = verify_accepted_phase(
            &deps.registered_member,
            &call_deps,
            params,
            payload.base_execution_key,
            &mut runner,
        )
        .await?;

        let baseline = build_baseline_valid_case(
            &deps.registered_member,
            payload.base_execution_key,
            &mut runner,
        )?;
        let refused_unaccepted_descriptors = verify_unaccepted_descriptors_and_unselected_phase(
            &deps.registered_member,
            &call_deps,
            &baseline,
            payload.base_execution_key,
            &mut runner,
        )
        .await?;
        let refused_out_of_bounds_cases =
            verify_bounds_phase(&deps.registered_member, &call_deps, &baseline).await?;
        let refused_malformed_encodings = verify_malformed_phase(
            &deps.registered_member,
            &call_deps,
            &baseline,
            params.cases_per_combination,
            &mut runner,
        )
        .await?;

        Ok(PlatformPathsConsumerContractReport {
            member,
            accepted_samples,
            refused_unaccepted_descriptors,
            refused_out_of_bounds_cases,
            refused_malformed_encodings,
        })
    })
}
