//! Shared seeded-runner helpers and crash-repetition determinism verification phase for [`super::port_contract`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{PrincipalId, arb_principal_id_for_form};

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use crate::call::{
    PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload,
    PlatformPathsContractRunnerPayload, PlatformPathsRegisteredMember,
    SinglePlatformPathsMemberDepsParams, call_platform_paths,
};
use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
    PlatformPathsInputForms, PlatformPathsMemberDeclaration, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams, PrincipalPermissionScope, StoreRootKind,
};
use crate::port::{
    DiscoveredPlatformPathsReceiptParams, DiscoveredPlatformPathsView, PlatformPathsDiscoveryInput,
    PlatformPathsInvocationEnvelope, PlatformPathsKeyedDigestParams, PlatformPathsPortParams,
    PlatformPathsPortPayload, arb_host_target_product_for_form,
};

use super::interface_contract::{
    CoincidingStoreRootPair, DeclaredProbeDefaults, InternalPortContractCheckReturn,
    OptionalCoincidingStoreRootPair, PlatformPathsPortContractViolation,
};
use super::interface_identifiers::PlatformPathsPortContractStage;
use super::substitute_paths::paths_coincide;

pub(super) fn build_seeded_runner(seed: [u8; 32]) -> TestRunner {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let config = Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    TestRunner::new_with_rng(config, rng)
}

pub(super) const fn host_target_form(
    path_syntax: PathSyntaxKind,
    architecture: HostArchitectureIdentifier,
    permission_scope: PrincipalPermissionScope,
) -> HostTargetFormDescriptor {
    let spec = HostTargetSpec {
        architecture,
        permission_scope,
    };
    match path_syntax {
        PathSyntaxKind::PosixAbsolute => HostTargetFormDescriptor::PosixAbsolute(spec),
        PathSyntaxKind::WindowsAbsolute => HostTargetFormDescriptor::WindowsAbsolute(spec),
    }
}

pub(super) fn derive_probe_key(
    base_key: ExecutionStageIdempotencyKey,
    scope_kind: ExecutionIdempotencyScopeKind,
    salt: u8,
    stage: PlatformPathsPortContractStage,
) -> InternalPortContractCheckReturn<ExecutionStageIdempotencyKey> {
    let mut correlation_id = *base_key.correlation_id();
    correlation_id[0] ^= salt;
    if correlation_id.iter().all(|&byte| byte == 0_u8) {
        correlation_id[1] ^= 0xA5_u8;
    }
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest: *base_key.stage_identity_digest(),
        issued_at_unix_millis: base_key.issued_at_unix_millis(),
    })
    .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })
}

pub(super) fn first_declared_defaults(
    declaration: &PlatformPathsMemberDeclaration,
    stage: PlatformPathsPortContractStage,
) -> InternalPortContractCheckReturn<DeclaredProbeDefaults> {
    let execution_scope = declaration
        .admitted_execution_scopes()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let architecture = declaration
        .supported_architectures()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let permission_scope = declaration
        .supported_permission_scopes()
        .iter()
        .copied()
        .next()
        .ok_or(PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    Ok(DeclaredProbeDefaults {
        execution_scope,
        architecture,
        permission_scope,
    })
}

pub(super) fn draw_principal(
    form: protocol_products::deployment_identity::PrincipalIdFormDescriptor,
    runner: &mut TestRunner,
    stage: PlatformPathsPortContractStage,
) -> InternalPortContractCheckReturn<PrincipalId> {
    arb_principal_id_for_form(form)
        .new_tree(runner)
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })
        .map(|tree| tree.current())
}

pub(super) fn find_coinciding_pair(
    path_syntax: PathSyntaxKind,
    left: &DiscoveredPlatformPathsView,
    right: &DiscoveredPlatformPathsView,
) -> OptionalCoincidingStoreRootPair {
    for left_root in StoreRootKind::ALL {
        let left_path = &left.store_root(left_root).directory_path;
        for right_root in StoreRootKind::ALL {
            let right_path = &right.store_root(right_root).directory_path;
            if paths_coincide(path_syntax, left_path, right_path) {
                return Some(CoincidingStoreRootPair {
                    left_root,
                    right_root,
                });
            }
        }
    }
    None
}

pub(super) async fn verify_crash_repetition_determinism(
    healthy_member: &PlatformPathsRegisteredMember,
    runner_payload: &PlatformPathsContractRunnerPayload,
    runner: &mut TestRunner,
) -> InternalPortContractCheckReturn<usize> {
    let stage = PlatformPathsPortContractStage::CrashRepetitionDeterminism;
    let declaration = healthy_member.declaration();
    let member = declaration.member();
    let path_syntax = declaration.path_syntax();
    let defaults = first_declared_defaults(declaration, stage)?;
    let execution_scope = defaults.execution_scope;
    let architecture = defaults.architecture;
    let permission_scope = defaults.permission_scope;
    let call_deps =
        PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
            registered: healthy_member.clone(),
        });
    let plan_parameters =
        PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
            target_path_syntax: path_syntax,
            target_architecture: architecture,
            permission_scope,
            max_path_bytes: declaration.max_supported_path_bytes_u16(),
        })
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?;
    let host_form = host_target_form(path_syntax, architecture, permission_scope);
    let host_target = arb_host_target_product_for_form(host_form)
        .new_tree(runner)
        .map_err(|_| PlatformPathsPortContractViolation::SampleGenerationFailed { stage })?
        .current();

    let mut verified_probes = 0_usize;
    let mut salt = 1_u8;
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

        let holder_principal = draw_principal(principal_form, runner, stage)?;
        let input = PlatformPathsDiscoveryInput {
            holder_principal,
            host_target: host_target.clone(),
        };
        let first_key = derive_probe_key(
            runner_payload.base_execution_key,
            execution_scope,
            salt,
            stage,
        )?;
        salt = salt.saturating_add(1_u8);
        let second_key = derive_probe_key(
            runner_payload.base_execution_key,
            execution_scope,
            salt,
            stage,
        )?;
        salt = salt.saturating_add(1_u8);

        let first_discovered = healthy_member
            .port()
            .discover(
                PlatformPathsPortParams { plan_parameters },
                PlatformPathsPortPayload {
                    execution_key: first_key,
                    envelope: PlatformPathsInvocationEnvelope::Fresh(input.clone()),
                },
            )
            .await
            .map_err(
                |err| PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                    stage,
                    member,
                    disposition: err.disposition(),
                },
            )?;
        let first_view = first_discovered
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: expected_output_forms.clone(),
            })
            .map_err(|product_error| {
                PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                    stage,
                    product_error,
                }
            })?;
        let first_digest = first_discovered
            .keyed_digest(PlatformPathsKeyedDigestParams {
                secret: &runner_payload.digest_secret,
                digest_key: &runner_payload.digest_key,
                context: member.name().as_bytes(),
            })
            .map_err(|product_error| {
                PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                    stage,
                    product_error,
                }
            })?;

        let second_discovered = call_platform_paths(
            &call_deps,
            PlatformPathsCallParams {
                identifier: member,
                plan_parameters,
            },
            PlatformPathsCallPayload {
                execution_key: second_key,
                envelope: PlatformPathsInvocationEnvelope::Fresh(input),
            },
        )
        .await
        .map_err(
            |err| PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                stage,
                member,
                disposition: err.disposition(),
            },
        )?;
        let second_view = second_discovered
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms,
            })
            .map_err(|product_error| {
                PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                    stage,
                    product_error,
                }
            })?;
        let second_digest = second_discovered
            .keyed_digest(PlatformPathsKeyedDigestParams {
                secret: &runner_payload.digest_secret,
                digest_key: &runner_payload.digest_key,
                context: member.name().as_bytes(),
            })
            .map_err(|product_error| {
                PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                    stage,
                    product_error,
                }
            })?;

        if first_view != second_view || first_digest != second_digest {
            return Err(
                PlatformPathsPortContractViolation::NonDeterministicRepeatDiscovery { member },
            );
        }
        verified_probes = verified_probes.saturating_add(1_usize);
    }

    Ok(verified_probes)
}
