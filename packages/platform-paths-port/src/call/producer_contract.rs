//! Reusable `test-support` four-slot producer-contract runner [`run_platform_paths_producer_contract`] for [`super`].

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use crate::declaration::{
    PlatformPathsInputForms, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams,
};
use crate::port::{
    PlatformPathsInputFingerprintParams, PlatformPathsInvocationEnvelope,
    PlatformPathsKeyedDigestParams, PlatformPathsPortParams, PlatformPathsPortPayload,
    arb_platform_paths_discovery_input_for_forms,
};

use super::call_platform_paths;
use super::contract_types::{
    admitted_path_byte_limits, build_seeded_runner, checked_increment,
    derive_execution_key_for_scope, generate_strategy_samples, host_target_form,
    replay_persisted_regressions, validate_runner_inputs, verify_emitted_output_conformance,
};
use super::interface::{
    PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload,
    SinglePlatformPathsMemberDepsParams,
};
use super::interface_contract::{
    PlatformPathsContractCheckStage, PlatformPathsContractRunnerDeps,
    PlatformPathsContractRunnerParams, PlatformPathsContractRunnerPayload,
    PlatformPathsContractViolation, PlatformPathsProducerContractFuture,
    PlatformPathsProducerContractReport,
};

/// Executes the reusable `platform-paths-port` producer-contract runner across persisted regressions and every accepted `(execution_scope, holder_principal, architecture, permission_scope, path_byte_limit)` combination (`SI-03@v2`, `SI-05@v2`, `ST-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-PRODUCER-CONTRACT-VERIFIES-ALL-ACCEPTED-COMBINATIONS, BRANCH-PRODUCER-CONTRACT-INVALID-RUNNER-INPUTS
/// // Contract: run_platform_paths_producer_contract verifies all accepted combinations on a compliant member and refuses zero cases_per_combination fail-closed.
/// // Arrange: a minimal compliant Linux IPlatformPathsPort wired into PlatformPathsContractRunnerDeps, valid 1-case params, and invalid 0-case params.
/// // Act: poll run_platform_paths_producer_contract for both valid and invalid params.
/// // Assert: valid params return Ok(report) with verified_combinations >= 1 and verified_samples >= 1, while 0-case params return Err(CasesPerCombinationOutOfBounds).
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use platform_paths_port::acceptance::{
///     PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
///     accept_platform_paths,
/// };
/// use platform_paths_port::call::{
///     MAX_CONTRACT_CASES_PER_COMBINATION, MIN_CONTRACT_CASES_PER_COMBINATION,
///     PlatformPathsContractRunnerDepsOverrides, PlatformPathsContractRunnerParamsOverrides,
///     PlatformPathsContractViolation, ValidatedPlatformPathsRegisteredMemberParamsOverrides,
///     build_platform_paths_contract_runner_deps, build_platform_paths_contract_runner_params,
///     build_platform_paths_contract_runner_payload, build_platform_paths_registered_member,
///     run_platform_paths_producer_contract,
/// };
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
///     PlatformPathsMemberDeclaration, PlatformPathsMemberDeclarationConstructorParamsOverrides,
///     PrincipalPermissionScope, build_platform_paths_member_declaration,
/// };
/// use platform_paths_port::port::{
///     DiscoveredPlatformPathsConstructorParamsOverrides, IPlatformPathsPort,
///     PlatformPathsCallFuture, PlatformPathsPortParams, PlatformPathsPortPayload,
///     build_discovered_platform_paths,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// struct DocProducerPort {
///     declaration: PlatformPathsMemberDeclaration,
/// }
///
/// impl IPlatformPathsPort for DocProducerPort {
///     fn discover<'a>(
///         &'a self,
///         params: PlatformPathsPortParams,
///         payload: PlatformPathsPortPayload,
///     ) -> PlatformPathsCallFuture<'a> {
///         let decl = self.declaration.clone();
///         Box::pin(async move {
///             let forms = match accept_platform_paths(
///                 &PlatformPathsAcceptanceDeps {},
///                 PlatformPathsAcceptanceParams {
///                     declaration: decl,
///                     plan_parameters: params.plan_parameters,
///                 },
///                 PlatformPathsAcceptancePayload {
///                     execution_scope: payload.execution_scope_kind(),
///                     input_forms: payload.input_forms(),
///                 },
///             ) {
///                 Ok(forms) => forms,
///                 Err(refusal) => {
///                     return Err(
///                         platform_paths_port::error::PlatformPathsError::from_member_source(
///                             platform_paths_port::error::MemberSourceErrorParams {
///                                 disposition: platform_paths_port::error::PlatformPathsDisposition::ValueRefusal,
///                                 context: platform_paths_port::error::PlatformPathsFailureContext {
///                                     execution_key: Some(payload.execution_key),
///                                     member: Some(PlatformPathsIdentifier::Linux),
///                                     principal_form: Some(payload.input_forms().holder_principal),
///                                     store_root: None,
///                                     failed_capability:
///                                         platform_paths_port::error::PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
///                                     recovery_action:
///                                         platform_paths_port::error::PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
///                                 },
///                                 source: Box::new(refusal),
///                             },
///                         ),
///                     );
///                 }
///             };
///             Ok(build_discovered_platform_paths(
///                 DiscoveredPlatformPathsConstructorParamsOverrides {
///                     output_forms: Some(forms),
///                     store_roots: None,
///                 },
///             ))
///         })
///     }
/// }
///
/// // Arrange
/// let declaration = build_platform_paths_member_declaration(
///     PlatformPathsMemberDeclarationConstructorParamsOverrides {
///         member: Some(PlatformPathsIdentifier::Linux),
///         path_syntax: Some(PathSyntaxKind::PosixAbsolute),
///         accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
///         supported_architectures: Some(BTreeSet::from([HostArchitectureIdentifier::X86_64])),
///         supported_permission_scopes: Some(BTreeSet::from([
///             PrincipalPermissionScope::HolderUserExclusive,
///         ])),
///         admitted_execution_scopes: Some(BTreeSet::from([
///             ExecutionIdempotencyScopeKind::StageExecution,
///         ])),
///         ..Default::default()
///     },
/// );
/// let port: Arc<dyn IPlatformPathsPort> = Arc::new(DocProducerPort {
///     declaration: declaration.clone(),
/// });
/// let deps = build_platform_paths_contract_runner_deps(
///     Arc::clone(&port),
///     PlatformPathsContractRunnerDepsOverrides {
///         registered_member: Some(build_platform_paths_registered_member(
///             port,
///             ValidatedPlatformPathsRegisteredMemberParamsOverrides {
///                 declaration: Some(declaration),
///             },
///         )),
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut ok_fut = run_platform_paths_producer_contract(
///     &deps,
///     build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
///         cases_per_combination: Some(1_u16),
///         deterministic_seed: None,
///     }),
///     build_platform_paths_contract_runner_payload(Default::default()),
/// );
/// let mut bad_fut = run_platform_paths_producer_contract(
///     &deps,
///     build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
///         cases_per_combination: Some(0_u16),
///         deterministic_seed: None,
///     }),
///     build_platform_paths_contract_runner_payload(Default::default()),
/// );
/// let ok_poll = ok_fut.as_mut().poll(&mut cx);
/// let bad_poll = bad_fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert!(matches!(
///     ok_poll,
///     Poll::Ready(Ok(report))
///         if report.member == PlatformPathsIdentifier::Linux
///             && report.verified_combinations == 3_usize
///             && report.verified_samples == 3_usize
/// ));
/// assert_eq!(
///     bad_poll,
///     Poll::Ready(Err(
///         PlatformPathsContractViolation::CasesPerCombinationOutOfBounds {
///             cases_per_combination: 0_u16,
///             min_allowed: MIN_CONTRACT_CASES_PER_COMBINATION,
///             max_allowed: MAX_CONTRACT_CASES_PER_COMBINATION,
///         }
///     ))
/// );
/// ```
pub fn run_platform_paths_producer_contract<'a>(
    deps: &'a PlatformPathsContractRunnerDeps,
    params: PlatformPathsContractRunnerParams,
    payload: PlatformPathsContractRunnerPayload,
) -> PlatformPathsProducerContractFuture<'a> {
    Box::pin(async move {
        validate_runner_inputs(params, &payload)?;
        replay_persisted_regressions()?;

        let declaration = deps.registered_member.declaration();
        let member = declaration.member();
        let path_syntax = declaration.path_syntax();
        let call_deps =
            PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
                registered: deps.registered_member.clone(),
            });
        let admitted_limits = admitted_path_byte_limits(declaration.max_supported_path_bytes_u16());
        let mut runner = build_seeded_runner(params.deterministic_seed);
        let mut verified_combinations: usize = 0;
        let mut verified_samples: usize = 0;

        for &execution_scope in declaration.admitted_execution_scopes() {
            let execution_key = derive_execution_key_for_scope(
                payload.base_execution_key,
                execution_scope,
                PlatformPathsContractCheckStage::AcceptedInputCombination,
            )?;
            for &holder_principal in declaration.accepted_principal_forms() {
                for &architecture in declaration.supported_architectures() {
                    for &permission_scope in declaration.supported_permission_scopes() {
                        let host_target =
                            host_target_form(path_syntax, architecture, permission_scope);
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
                                    stage:
                                        PlatformPathsContractCheckStage::AcceptedInputCombination,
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
                                PlatformPathsContractViolation::UnexpectedAcceptanceFailure {
                                    refusal,
                                }
                            })?;

                            let samples = generate_strategy_samples(
                                arb_platform_paths_discovery_input_for_forms(input_forms),
                                params.cases_per_combination,
                                &mut runner,
                                PlatformPathsContractCheckStage::AcceptedInputCombination,
                            )?;

                            for input in samples {
                                let _fingerprint = input
                                    .compute_input_fingerprint(PlatformPathsInputFingerprintParams {
                                        secret: &payload.digest_secret,
                                        digest_key: &payload.digest_key,
                                        context: member.name().as_bytes(),
                                    })
                                    .map_err(|product_error| {
                                        PlatformPathsContractViolation::DigestOrFingerprintFailed {
                                            stage: PlatformPathsContractCheckStage::OutputConformanceAndDigest,
                                            product_error,
                                        }
                                    })?;

                                let direct_discovered = deps
                                    .registered_member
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
                                    &direct_discovered,
                                )?;

                                let _direct_digest = direct_discovered
                                    .keyed_digest(PlatformPathsKeyedDigestParams {
                                        secret: &payload.digest_secret,
                                        digest_key: &payload.digest_key,
                                        context: member.name().as_bytes(),
                                    })
                                    .map_err(|product_error| {
                                        PlatformPathsContractViolation::DigestOrFingerprintFailed {
                                            stage: PlatformPathsContractCheckStage::OutputConformanceAndDigest,
                                            product_error,
                                        }
                                    })?;

                                let called_discovered = call_platform_paths(
                                    &call_deps,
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
                                        stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
                                        member,
                                        disposition: err.disposition(),
                                    }
                                })?;

                                verify_emitted_output_conformance(
                                    member,
                                    &expected_output_forms,
                                    &called_discovered,
                                )?;

                                let _called_digest = called_discovered
                                    .keyed_digest(PlatformPathsKeyedDigestParams {
                                        secret: &payload.digest_secret,
                                        digest_key: &payload.digest_key,
                                        context: member.name().as_bytes(),
                                    })
                                    .map_err(|product_error| {
                                        PlatformPathsContractViolation::DigestOrFingerprintFailed {
                                            stage: PlatformPathsContractCheckStage::OutputConformanceAndDigest,
                                            product_error,
                                        }
                                    })?;

                                verified_samples = checked_increment(
                                    verified_samples,
                                    PlatformPathsContractCheckStage::OutputConformanceAndDigest,
                                )?;
                            }
                            verified_combinations = checked_increment(
                                verified_combinations,
                                PlatformPathsContractCheckStage::OutputConformanceAndDigest,
                            )?;
                        }
                    }
                }
            }
        }

        Ok(PlatformPathsProducerContractReport {
            member,
            verified_combinations,
            verified_samples,
        })
    })
}
