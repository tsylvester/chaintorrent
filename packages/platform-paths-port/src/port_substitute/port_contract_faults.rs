//! Outer-edge refusal fidelity and transient-retry recovery verification phases for [`super::port_contract`].

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use crate::call::{
    PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload,
    PlatformPathsContractRunnerPayload, PlatformPathsRegisteredMember,
    SinglePlatformPathsMemberDepsParams, ValidatedPlatformPathsRegisteredMemberParams,
    call_platform_paths,
};
use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsInputForms, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams,
};
use crate::error::PlatformPathsError;
use crate::port::{
    DiscoveredPlatformPathsReceiptParams, PlatformPathsDiscoveryInput,
    PlatformPathsInvocationEnvelope, PlatformPathsPortParams, PlatformPathsPortPayload,
    arb_host_target_product_for_form,
};

use super::interface_contract::{
    InternalPortContractCheckReturn, PlatformPathsPortContractDeps,
    PlatformPathsPortContractViolation,
};
use super::interface_identifiers::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractStage,
};
use super::port_contract_phases::{
    derive_probe_key, draw_principal, first_declared_defaults, host_target_form,
};

fn verify_outer_refusal_error(
    scenario: PlatformPathsOuterRefusalScenario,
    member: PlatformPathsIdentifier,
    probe_key: ExecutionStageIdempotencyKey,
    err: PlatformPathsError,
) -> InternalPortContractCheckReturn<()> {
    let expected_disposition = scenario.expected_disposition().into_disposition();
    let actual_disposition = err.disposition();
    if actual_disposition != expected_disposition {
        return Err(
            PlatformPathsPortContractViolation::OuterRefusalDispositionMismatch {
                scenario,
                expected_disposition,
                actual_disposition,
            },
        );
    }
    if !err.has_member_source() || Error::source(&err).is_none() || err.refusal_detail().is_some() {
        return Err(
            PlatformPathsPortContractViolation::OuterRefusalMissingOpaqueMemberSource { scenario },
        );
    }
    let expected_capability = scenario.expected_failed_capability();
    let expected_action = scenario.expected_recovery_action();
    let ctx = err.context();
    if ctx.failed_capability != expected_capability || ctx.recovery_action != expected_action {
        return Err(
            PlatformPathsPortContractViolation::OuterRefusalContextMismatch {
                scenario,
                expected_capability,
                actual_capability: ctx.failed_capability,
                expected_action,
                actual_action: ctx.recovery_action,
            },
        );
    }
    if ctx.member != Some(member) || ctx.execution_key != Some(probe_key) {
        return Err(
            PlatformPathsPortContractViolation::OuterRefusalMemberOrKeyAttributionMismatch {
                scenario,
            },
        );
    }
    let single_use_form_count = err.unconsumed_single_use_forms().len();
    if single_use_form_count > 0_usize {
        return Err(
            PlatformPathsPortContractViolation::OuterRefusalUnexpectedSingleUseRecovery {
                scenario,
                count: single_use_form_count,
            },
        );
    }
    let secret_form_count = err.unconsumed_secret_forms().len();
    if secret_form_count > 0_usize {
        return Err(
            PlatformPathsPortContractViolation::OuterRefusalUnexpectedSingleUseRecovery {
                scenario,
                count: secret_form_count,
            },
        );
    }
    let moved_count = err.into_unconsumed_single_use_inputs().len();
    if moved_count > 0_usize {
        return Err(
            PlatformPathsPortContractViolation::OuterRefusalUnexpectedSingleUseRecovery {
                scenario,
                count: moved_count,
            },
        );
    }
    Ok(())
}

pub(super) async fn verify_outer_refusal_fixtures(
    deps: &PlatformPathsPortContractDeps,
    runner_payload: &PlatformPathsContractRunnerPayload,
    runner: &mut TestRunner,
) -> InternalPortContractCheckReturn<usize> {
    let stage = PlatformPathsPortContractStage::OuterEdgeRefusalFidelity;
    if deps.refusal_fixtures.is_empty() {
        return Ok(0_usize);
    }
    let declaration = deps.healthy_member.declaration();
    let member = declaration.member();
    let path_syntax = declaration.path_syntax();
    let defaults = first_declared_defaults(declaration, stage)?;
    let execution_scope = defaults.execution_scope;
    let architecture = defaults.architecture;
    let permission_scope = defaults.permission_scope;
    let principal_form = declaration
        .accepted_principal_forms()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let plan_parameters =
        PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
            target_path_syntax: path_syntax,
            target_architecture: architecture,
            permission_scope,
            max_path_bytes: declaration.max_supported_path_bytes_u16(),
        })
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let host_form = host_target_form(path_syntax, architecture, permission_scope);
    let holder_principal = draw_principal(principal_form, runner, stage)?;
    let host_target = arb_host_target_product_for_form(host_form)
        .new_tree(runner)
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?
        .current();
    let discovery_input = PlatformPathsDiscoveryInput {
        holder_principal,
        host_target,
    };

    let mut verified_scenarios = 0_usize;
    let mut salt = 96_u8;
    for (&scenario, refusal_port) in &deps.refusal_fixtures {
        let direct_key = derive_probe_key(
            runner_payload.base_execution_key,
            execution_scope,
            salt,
            stage,
        )?;
        salt = salt.saturating_add(1_u8);
        match refusal_port
            .discover(
                PlatformPathsPortParams { plan_parameters },
                PlatformPathsPortPayload {
                    execution_key: direct_key,
                    envelope: PlatformPathsInvocationEnvelope::Fresh(discovery_input.clone()),
                },
            )
            .await
        {
            Ok(_) => {
                return Err(
                    PlatformPathsPortContractViolation::OuterRefusalUnexpectedlySucceeded {
                        scenario,
                        member,
                    },
                );
            }
            Err(direct_err) => {
                verify_outer_refusal_error(scenario, member, direct_key, direct_err)?;
            }
        }

        let call_key = derive_probe_key(
            runner_payload.base_execution_key,
            execution_scope,
            salt,
            stage,
        )?;
        salt = salt.saturating_add(1_u8);
        let call_deps =
            PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
                registered: PlatformPathsRegisteredMember::from_validated(
                    ValidatedPlatformPathsRegisteredMemberParams {
                        declaration: declaration.clone(),
                        port: Arc::clone(refusal_port),
                    },
                ),
            });
        match call_platform_paths(
            &call_deps,
            PlatformPathsCallParams {
                identifier: member,
                plan_parameters,
            },
            PlatformPathsCallPayload {
                execution_key: call_key,
                envelope: PlatformPathsInvocationEnvelope::Fresh(discovery_input.clone()),
            },
        )
        .await
        {
            Ok(_) => {
                return Err(
                    PlatformPathsPortContractViolation::OuterRefusalUnexpectedlySucceeded {
                        scenario,
                        member,
                    },
                );
            }
            Err(call_err) => {
                verify_outer_refusal_error(scenario, member, call_key, call_err)?;
            }
        }

        verified_scenarios = verified_scenarios.saturating_add(1_usize);
    }

    Ok(verified_scenarios)
}

pub(super) async fn verify_transient_recovery(
    deps: &PlatformPathsPortContractDeps,
    runner_payload: &PlatformPathsContractRunnerPayload,
    runner: &mut TestRunner,
) -> InternalPortContractCheckReturn<usize> {
    let stage = PlatformPathsPortContractStage::TransientRetryRecovery;
    let Some(recovery_port) = &deps.transient_recovery_port else {
        return Ok(0_usize);
    };
    let declaration = deps.healthy_member.declaration();
    let member = declaration.member();
    let path_syntax = declaration.path_syntax();
    let defaults = first_declared_defaults(declaration, stage)?;
    let execution_scope = defaults.execution_scope;
    let architecture = defaults.architecture;
    let permission_scope = defaults.permission_scope;
    let principal_form = declaration
        .accepted_principal_forms()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let plan_parameters =
        PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
            target_path_syntax: path_syntax,
            target_architecture: architecture,
            permission_scope,
            max_path_bytes: declaration.max_supported_path_bytes_u16(),
        })
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let host_form = host_target_form(path_syntax, architecture, permission_scope);
    let input_forms = PlatformPathsInputForms {
        holder_principal: principal_form,
        host_target: host_form,
    };
    let expected_output_forms =
        accept_platform_paths(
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
            PlatformPathsPortContractViolation::UnexpectedAcceptanceFailure { stage, refusal }
        })?;
    let holder_principal = draw_principal(principal_form, runner, stage)?;
    let host_target = arb_host_target_product_for_form(host_form)
        .new_tree(runner)
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?
        .current();
    let recovery_key = derive_probe_key(
        runner_payload.base_execution_key,
        execution_scope,
        0xC3_u8,
        stage,
    )?;

    let recovered = recovery_port
        .discover(
            PlatformPathsPortParams { plan_parameters },
            PlatformPathsPortPayload {
                execution_key: recovery_key,
                envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
                    holder_principal,
                    host_target,
                }),
            },
        )
        .await
        .map_err(
            |err| PlatformPathsPortContractViolation::TransientRecoveryRefused {
                member,
                disposition: err.disposition(),
            },
        )?;
    let _validated = recovered
        .decode_receipt(DiscoveredPlatformPathsReceiptParams {
            expected_output_forms,
        })
        .map_err(|product_error| {
            PlatformPathsPortContractViolation::TransientRecoveryOutputInvalid {
                member,
                product_error,
            }
        })?;

    Ok(1_usize)
}
