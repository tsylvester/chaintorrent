//! `test-support` refusal-verification phases (unaccepted descriptors, cross-slot mismatches, unselected members, bounds, and malformed encodings) for [`super::consumer_contract`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, arb_principal_id_for_form,
};

use crate::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsInputForms,
    PlatformPathsInputSlot, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams, PlatformPathsSlot, PrincipalPermissionScope,
};
use crate::error::{PlatformPathsDisposition, PlatformPathsError, PlatformPathsRefusalDetail};
use crate::port::{
    HostTargetProduct, HostTargetProductConstructorParams, HostTargetView,
    PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, arb_platform_paths_discovery_input_for_forms,
};

use super::call_platform_paths;
use super::contract_types::{
    checked_increment, derive_execution_key_for_scope, host_target_form,
    verify_value_refusal_and_empty_recovery,
};
use super::interface::{
    PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload,
    PlatformPathsRegisteredMember,
};
use super::interface_contract::{PlatformPathsContractCheckStage, PlatformPathsContractViolation};

pub(super) struct BaselineValidCase {
    pub(super) execution_scope: ExecutionIdempotencyScopeKind,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) path_syntax: PathSyntaxKind,
    pub(super) architecture: HostArchitectureIdentifier,
    pub(super) permission_scope: PrincipalPermissionScope,
    pub(super) plan_parameters: PlatformPathsPlanParameters,
    pub(super) discovery_input: PlatformPathsDiscoveryInput,
}

pub(super) fn build_baseline_valid_case(
    registered: &PlatformPathsRegisteredMember,
    base_execution_key: ExecutionStageIdempotencyKey,
    runner: &mut TestRunner,
) -> Result<BaselineValidCase, PlatformPathsContractViolation> {
    let decl = registered.declaration();
    let stage = PlatformPathsContractCheckStage::UnacceptedDescriptorRefusal;
    let execution_scope = decl
        .admitted_execution_scopes()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
    let principal_form = decl
        .accepted_principal_forms()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
    let architecture = decl
        .supported_architectures()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
    let permission_scope = decl
        .supported_permission_scopes()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
    let path_syntax = decl.path_syntax();
    let plan_parameters =
        PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
            target_path_syntax: path_syntax,
            target_architecture: architecture,
            permission_scope,
            max_path_bytes: decl.max_supported_path_bytes_u16(),
        })
        .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
    let execution_key = derive_execution_key_for_scope(base_execution_key, execution_scope, stage)?;
    let input_forms = PlatformPathsInputForms {
        holder_principal: principal_form,
        host_target: host_target_form(path_syntax, architecture, permission_scope),
    };
    let discovery_input = arb_platform_paths_discovery_input_for_forms(input_forms)
        .new_tree(runner)
        .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?
        .current();
    Ok(BaselineValidCase {
        execution_scope,
        execution_key,
        principal_form,
        path_syntax,
        architecture,
        permission_scope,
        plan_parameters,
        discovery_input,
    })
}

fn check_refusal_with_optional_slot(
    err: PlatformPathsError,
    stage: PlatformPathsContractCheckStage,
    expected_slot: Option<PlatformPathsSlot>,
) -> Result<(), PlatformPathsContractViolation> {
    if let Some(slot) = expected_slot {
        let actual_matches = err.refusal_detail()
            == Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            });
        if !actual_matches {
            if err.disposition() != PlatformPathsDisposition::ValueRefusal {
                return verify_value_refusal_and_empty_recovery(err, stage);
            }
            return Err(
                PlatformPathsContractViolation::MissingExpectedReceiptFormRefusal {
                    expected_slot: slot,
                },
            );
        }
    }
    verify_value_refusal_and_empty_recovery(err, stage)
}

pub(super) async fn verify_refusal_on_port_and_call(
    registered: &PlatformPathsRegisteredMember,
    call_deps: &PlatformPathsCallDeps,
    plan_parameters: PlatformPathsPlanParameters,
    execution_key: ExecutionStageIdempotencyKey,
    input: PlatformPathsDiscoveryInput,
    stage: PlatformPathsContractCheckStage,
    expected_slot: Option<PlatformPathsSlot>,
) -> Result<(), PlatformPathsContractViolation> {
    let member = registered.member();
    match registered
        .port()
        .discover(
            PlatformPathsPortParams { plan_parameters },
            PlatformPathsPortPayload {
                execution_key,
                envelope: PlatformPathsInvocationEnvelope::Fresh(input.clone()),
            },
        )
        .await
    {
        Ok(_) => {
            return Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded { stage, member });
        }
        Err(port_err) => check_refusal_with_optional_slot(port_err, stage, expected_slot)?,
    }
    match call_platform_paths(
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
    {
        Ok(_) => Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded { stage, member }),
        Err(call_err) => check_refusal_with_optional_slot(call_err, stage, expected_slot),
    }
}

fn make_host_target_product(
    path_syntax: PathSyntaxKind,
    architecture: HostArchitectureIdentifier,
    permission_scope: PrincipalPermissionScope,
    stage: PlatformPathsContractCheckStage,
) -> Result<HostTargetProduct, PlatformPathsContractViolation> {
    let view = HostTargetView {
        path_syntax,
        architecture,
        permission_scope,
    };
    HostTargetProduct::try_new(HostTargetProductConstructorParams {
        form_descriptor: view.form_descriptor(),
        view,
    })
    .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })
}

async fn verify_host_and_plan_pair_refusal(
    registered: &PlatformPathsRegisteredMember,
    call_deps: &PlatformPathsCallDeps,
    baseline: &BaselineValidCase,
    bad_syntax: PathSyntaxKind,
    bad_arch: HostArchitectureIdentifier,
    bad_perm: PrincipalPermissionScope,
    refused: &mut usize,
) -> Result<(), PlatformPathsContractViolation> {
    let stage = PlatformPathsContractCheckStage::UnacceptedDescriptorRefusal;
    let host_slot = Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget));
    let bad_host = make_host_target_product(bad_syntax, bad_arch, bad_perm, stage)?;
    let input = PlatformPathsDiscoveryInput {
        holder_principal: baseline.discovery_input.holder_principal.clone(),
        host_target: bad_host,
    };
    verify_refusal_on_port_and_call(
        registered,
        call_deps,
        baseline.plan_parameters,
        baseline.execution_key,
        input,
        stage,
        host_slot,
    )
    .await?;
    *refused = checked_increment(*refused, stage)?;

    let bad_plan =
        PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
            target_path_syntax: bad_syntax,
            target_architecture: bad_arch,
            permission_scope: bad_perm,
            max_path_bytes: baseline.plan_parameters.max_path_bytes(),
        })
        .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?;
    verify_refusal_on_port_and_call(
        registered,
        call_deps,
        bad_plan,
        baseline.execution_key,
        baseline.discovery_input.clone(),
        stage,
        None,
    )
    .await?;
    *refused = checked_increment(*refused, stage)?;
    Ok(())
}

pub(super) async fn verify_unaccepted_descriptors_and_unselected_phase(
    registered: &PlatformPathsRegisteredMember,
    call_deps: &PlatformPathsCallDeps,
    baseline: &BaselineValidCase,
    base_execution_key: ExecutionStageIdempotencyKey,
    runner: &mut TestRunner,
) -> Result<usize, PlatformPathsContractViolation> {
    let decl = registered.declaration();
    let stage = PlatformPathsContractCheckStage::UnacceptedDescriptorRefusal;
    let host_slot = Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget));
    let principal_slot = Some(PlatformPathsSlot::Input(
        PlatformPathsInputSlot::HolderPrincipal,
    ));
    let mut refused: usize = 0;

    for scope in ExecutionIdempotencyScopeKind::ALL {
        if !decl.admitted_execution_scopes().contains(&scope) {
            let bad_key = derive_execution_key_for_scope(base_execution_key, scope, stage)?;
            verify_refusal_on_port_and_call(
                registered,
                call_deps,
                baseline.plan_parameters,
                bad_key,
                baseline.discovery_input.clone(),
                stage,
                None,
            )
            .await?;
            refused = checked_increment(refused, stage)?;
        }
    }

    for principal_form in PrincipalIdFormDescriptor::ALL {
        if !decl.accepted_principal_forms().contains(&principal_form) {
            let principal = arb_principal_id_for_form(principal_form)
                .new_tree(runner)
                .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?
                .current();
            let input = PlatformPathsDiscoveryInput {
                holder_principal: principal,
                host_target: baseline.discovery_input.host_target.clone(),
            };
            verify_refusal_on_port_and_call(
                registered,
                call_deps,
                baseline.plan_parameters,
                baseline.execution_key,
                input,
                stage,
                principal_slot,
            )
            .await?;
            refused = checked_increment(refused, stage)?;
        }
    }

    for syntax in PathSyntaxKind::ALL {
        if syntax != baseline.path_syntax {
            verify_host_and_plan_pair_refusal(
                registered,
                call_deps,
                baseline,
                syntax,
                baseline.architecture,
                baseline.permission_scope,
                &mut refused,
            )
            .await?;
        }
    }

    for arch in HostArchitectureIdentifier::ALL {
        if !decl.supported_architectures().contains(&arch) {
            verify_host_and_plan_pair_refusal(
                registered,
                call_deps,
                baseline,
                baseline.path_syntax,
                arch,
                baseline.permission_scope,
                &mut refused,
            )
            .await?;
        }
    }

    for perm in PrincipalPermissionScope::ALL {
        if !decl.supported_permission_scopes().contains(&perm) {
            verify_host_and_plan_pair_refusal(
                registered,
                call_deps,
                baseline,
                baseline.path_syntax,
                baseline.architecture,
                perm,
                &mut refused,
            )
            .await?;
        }
    }

    if let Some(&other_arch) = decl
        .supported_architectures()
        .iter()
        .find(|&&a| a != baseline.architecture)
    {
        let mismatched_host = make_host_target_product(
            baseline.path_syntax,
            other_arch,
            baseline.permission_scope,
            stage,
        )?;
        let input = PlatformPathsDiscoveryInput {
            holder_principal: baseline.discovery_input.holder_principal.clone(),
            host_target: mismatched_host,
        };
        verify_refusal_on_port_and_call(
            registered,
            call_deps,
            baseline.plan_parameters,
            baseline.execution_key,
            input,
            stage,
            host_slot,
        )
        .await?;
        refused = checked_increment(refused, stage)?;
    }

    if let Some(&other_perm) = decl
        .supported_permission_scopes()
        .iter()
        .find(|&&p| p != baseline.permission_scope)
    {
        let mismatched_host = make_host_target_product(
            baseline.path_syntax,
            baseline.architecture,
            other_perm,
            stage,
        )?;
        let input = PlatformPathsDiscoveryInput {
            holder_principal: baseline.discovery_input.holder_principal.clone(),
            host_target: mismatched_host,
        };
        verify_refusal_on_port_and_call(
            registered,
            call_deps,
            baseline.plan_parameters,
            baseline.execution_key,
            input,
            stage,
            host_slot,
        )
        .await?;
        refused = checked_increment(refused, stage)?;
    }

    let unselected_stage = PlatformPathsContractCheckStage::UnselectedMemberAndBoundsRefusal;
    for other_id in PlatformPathsIdentifier::ALL {
        if other_id != registered.member() {
            match call_platform_paths(
                call_deps,
                PlatformPathsCallParams {
                    identifier: other_id,
                    plan_parameters: baseline.plan_parameters,
                },
                PlatformPathsCallPayload {
                    execution_key: baseline.execution_key,
                    envelope: PlatformPathsInvocationEnvelope::Fresh(
                        baseline.discovery_input.clone(),
                    ),
                },
            )
            .await
            {
                Ok(_) => {
                    return Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded {
                        stage: unselected_stage,
                        member: other_id,
                    });
                }
                Err(err) => {
                    let matches_detail = err.refusal_detail()
                        == Some(&PlatformPathsRefusalDetail::UnselectedIdentifier {
                            identifier: other_id,
                        });
                    if !matches_detail {
                        if err.disposition() != PlatformPathsDisposition::ValueRefusal {
                            return verify_value_refusal_and_empty_recovery(err, unselected_stage)
                                .map(|()| refused);
                        }
                        return Err(
                            PlatformPathsContractViolation::MissingExpectedUnselectedIdentifier {
                                expected_identifier: other_id,
                            },
                        );
                    }
                    verify_value_refusal_and_empty_recovery(err, unselected_stage)?;
                    refused = checked_increment(refused, unselected_stage)?;
                }
            }
        }
    }

    Ok(refused)
}
