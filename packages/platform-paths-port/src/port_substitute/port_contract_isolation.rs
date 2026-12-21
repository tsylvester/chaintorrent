//! Holder-principal and `PrincipalPermissionScope` isolation verification phase for [`super::port_contract`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use crate::call::{PlatformPathsContractRunnerPayload, PlatformPathsRegisteredMember};
use crate::declaration::{
    PlatformPathsInputForms, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams, PrincipalPermissionScope,
};
use crate::port::{
    DiscoveredPlatformPathsReceiptParams, PlatformPathsDiscoveryInput,
    PlatformPathsInvocationEnvelope, PlatformPathsPortParams, PlatformPathsPortPayload,
    arb_host_target_product_for_form,
};

use super::interface_contract::{
    InternalPortContractCheckReturn, IsolationVerificationCounts,
    PlatformPathsPortContractViolation,
};
use super::interface_identifiers::PlatformPathsPortContractStage;
use super::port_contract_phases::{
    derive_probe_key, draw_principal, find_coinciding_pair, first_declared_defaults,
    host_target_form,
};

const MAX_DISTINCT_PRINCIPAL_DRAWS: u8 = 16;

pub(super) async fn verify_principal_and_scope_isolation(
    healthy_member: &PlatformPathsRegisteredMember,
    runner_payload: &PlatformPathsContractRunnerPayload,
    runner: &mut TestRunner,
) -> InternalPortContractCheckReturn<IsolationVerificationCounts> {
    let stage = PlatformPathsPortContractStage::PrincipalAndScopeIsolation;
    let declaration = healthy_member.declaration();
    let member = declaration.member();
    let path_syntax = declaration.path_syntax();
    let defaults = first_declared_defaults(declaration, stage)?;
    let execution_scope = defaults.execution_scope;
    let architecture = defaults.architecture;
    let permission_scope = defaults.permission_scope;
    let max_path_bytes = declaration.max_supported_path_bytes_u16();
    let plan_parameters =
        PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
            target_path_syntax: path_syntax,
            target_architecture: architecture,
            permission_scope,
            max_path_bytes,
        })
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let host_form = host_target_form(path_syntax, architecture, permission_scope);
    let host_target = arb_host_target_product_for_form(host_form)
        .new_tree(runner)
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?
        .current();

    let mut principal_pairs = 0_usize;
    let mut salt = 32_u8;
    for &principal_form in declaration.accepted_principal_forms() {
        let input_forms = PlatformPathsInputForms {
            holder_principal: principal_form,
            host_target: host_form,
        };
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
            PlatformPathsPortContractViolation::UnexpectedAcceptanceFailure { stage, refusal }
        })?;

        let left_principal = draw_principal(principal_form, runner, stage)?;
        let mut right_principal = None;
        for _attempt in 0_u8..MAX_DISTINCT_PRINCIPAL_DRAWS {
            let candidate = draw_principal(principal_form, runner, stage)?;
            if candidate != left_principal {
                right_principal = Some(candidate);
                break;
            }
        }
        let Some(right_principal) = right_principal else {
            return Err(PlatformPathsPortContractViolation::SampleGenerationFailed { stage });
        };

        let left_key = derive_probe_key(
            runner_payload.base_execution_key,
            execution_scope,
            salt,
            stage,
        )?;
        salt = salt.saturating_add(1_u8);
        let right_key = derive_probe_key(
            runner_payload.base_execution_key,
            execution_scope,
            salt,
            stage,
        )?;
        salt = salt.saturating_add(1_u8);

        let left_view = healthy_member
            .port()
            .discover(
                PlatformPathsPortParams { plan_parameters },
                PlatformPathsPortPayload {
                    execution_key: left_key,
                    envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
                        holder_principal: left_principal,
                        host_target: host_target.clone(),
                    }),
                },
            )
            .await
            .map_err(
                |err| PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                    stage,
                    member,
                    disposition: err.disposition(),
                },
            )?
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: expected_output_forms.clone(),
            })
            .map_err(|product_error| {
                PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                    stage,
                    product_error,
                }
            })?;

        let right_view = healthy_member
            .port()
            .discover(
                PlatformPathsPortParams { plan_parameters },
                PlatformPathsPortPayload {
                    execution_key: right_key,
                    envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
                        holder_principal: right_principal,
                        host_target: host_target.clone(),
                    }),
                },
            )
            .await
            .map_err(
                |err| PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                    stage,
                    member,
                    disposition: err.disposition(),
                },
            )?
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms,
            })
            .map_err(|product_error| {
                PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                    stage,
                    product_error,
                }
            })?;

        if let Some(pair) = find_coinciding_pair(path_syntax, &left_view, &right_view) {
            return Err(
                PlatformPathsPortContractViolation::CoincidingPathsAcrossDistinctPrincipals {
                    member,
                    principal_form,
                    left_root: pair.left_root,
                    right_root: pair.right_root,
                },
            );
        }
        principal_pairs = principal_pairs.saturating_add(1_usize);
    }

    let mut scope_pairs = 0_usize;
    let scopes = declaration.supported_permission_scopes();
    if scopes.contains(&PrincipalPermissionScope::HolderUserExclusive)
        && scopes.contains(&PrincipalPermissionScope::ServicePrincipalExclusive)
    {
        let user_plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: path_syntax,
                target_architecture: architecture,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                max_path_bytes,
            })
            .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
        let service_plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: path_syntax,
                target_architecture: architecture,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
                max_path_bytes,
            })
            .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
        let user_host_form = host_target_form(
            path_syntax,
            architecture,
            PrincipalPermissionScope::HolderUserExclusive,
        );
        let service_host_form = host_target_form(
            path_syntax,
            architecture,
            PrincipalPermissionScope::ServicePrincipalExclusive,
        );
        let user_host = arb_host_target_product_for_form(user_host_form)
            .new_tree(runner)
            .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?
            .current();
        let service_host = arb_host_target_product_for_form(service_host_form)
            .new_tree(runner)
            .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?
            .current();

        for &principal_form in declaration.accepted_principal_forms() {
            let user_expected = accept_platform_paths(
                &PlatformPathsAcceptanceDeps {},
                PlatformPathsAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_parameters: user_plan,
                },
                PlatformPathsAcceptancePayload {
                    execution_scope,
                    input_forms: PlatformPathsInputForms {
                        holder_principal: principal_form,
                        host_target: user_host_form,
                    },
                },
            )
            .map_err(|refusal| {
                PlatformPathsPortContractViolation::UnexpectedAcceptanceFailure { stage, refusal }
            })?;
            let service_expected = accept_platform_paths(
                &PlatformPathsAcceptanceDeps {},
                PlatformPathsAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_parameters: service_plan,
                },
                PlatformPathsAcceptancePayload {
                    execution_scope,
                    input_forms: PlatformPathsInputForms {
                        holder_principal: principal_form,
                        host_target: service_host_form,
                    },
                },
            )
            .map_err(|refusal| {
                PlatformPathsPortContractViolation::UnexpectedAcceptanceFailure { stage, refusal }
            })?;

            let principal = draw_principal(principal_form, runner, stage)?;
            let user_key = derive_probe_key(
                runner_payload.base_execution_key,
                execution_scope,
                salt,
                stage,
            )?;
            salt = salt.saturating_add(1_u8);
            let service_key = derive_probe_key(
                runner_payload.base_execution_key,
                execution_scope,
                salt,
                stage,
            )?;
            salt = salt.saturating_add(1_u8);

            let user_view = healthy_member
                .port()
                .discover(
                    PlatformPathsPortParams {
                        plan_parameters: user_plan,
                    },
                    PlatformPathsPortPayload {
                        execution_key: user_key,
                        envelope: PlatformPathsInvocationEnvelope::Fresh(
                            PlatformPathsDiscoveryInput {
                                holder_principal: principal.clone(),
                                host_target: user_host.clone(),
                            },
                        ),
                    },
                )
                .await
                .map_err(
                    |err| PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                        stage,
                        member,
                        disposition: err.disposition(),
                    },
                )?
                .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                    expected_output_forms: user_expected,
                })
                .map_err(|product_error| {
                    PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                        stage,
                        product_error,
                    }
                })?;

            let service_view = healthy_member
                .port()
                .discover(
                    PlatformPathsPortParams {
                        plan_parameters: service_plan,
                    },
                    PlatformPathsPortPayload {
                        execution_key: service_key,
                        envelope: PlatformPathsInvocationEnvelope::Fresh(
                            PlatformPathsDiscoveryInput {
                                holder_principal: principal,
                                host_target: service_host.clone(),
                            },
                        ),
                    },
                )
                .await
                .map_err(
                    |err| PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                        stage,
                        member,
                        disposition: err.disposition(),
                    },
                )?
                .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                    expected_output_forms: service_expected,
                })
                .map_err(|product_error| {
                    PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                        stage,
                        product_error,
                    }
                })?;

            if let Some(pair) = find_coinciding_pair(path_syntax, &user_view, &service_view) {
                return Err(
                    PlatformPathsPortContractViolation::CoincidingPathsAcrossPermissionScopes {
                        member,
                        left_root: pair.left_root,
                        right_root: pair.right_root,
                    },
                );
            }
            scope_pairs = scope_pairs.saturating_add(1_usize);
        }
    }

    Ok(IsolationVerificationCounts {
        principal_pairs,
        scope_pairs,
    })
}
