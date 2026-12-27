//! Unit tests for `Fresh` dispatch across `ResolvePackage` (`CacheOnly` and `DefaultHedged`), `SynthesizeOutagePackument`, and `EvaluateIndependenceHealth` (`(DefaultHedged, MemoryOnly)` alignment).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use resolution_stage_port::declaration::{
    EvaluateIndependenceHealthInputOverrides, HealthProbeComponent,
    ResolutionConsentStateConstructorParamsOverrides,
    ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides, ResolutionOperatingMode,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFinalityMode,
    ResolutionStageFreshInput, ResolutionStageInputForm, ResolutionStageInvocationEnvelope,
    ResolutionStageOperationKind, ResolutionStageOutput, ResolutionStageOutputForm,
    ResolutionStagePayloadOverrides, ResolutionStagePlanParametersConstructorParamsOverrides,
    ResolutionStagePortParams, ResolvePackageInputOverrides,
    SynthesizeOutagePackumentInputOverrides, build_evaluate_independence_health_input,
    build_resolution_consent_state, build_resolution_health_probe_policy,
    build_resolution_hedge_deadline_policy, build_resolution_stage_execution_context,
    build_resolution_stage_payload, build_resolution_stage_plan_parameters,
    build_resolve_package_input, build_synthesize_outage_packument_input,
};
use resolution_stage_port::port::IResolutionStagePort;

use super::test_harness_local::run_future;
use super::test_harness_store::{make_cache_only_stage, make_wired_stage};

/// Covers: PR-03, PR-06, PR-08, PR-09, PR-12, SI-13, SI-20, BRANCH-INVOKE-FRESH-RESOLVE-PACKAGE, BRANCH-INVOKE-FRESH-SYNTHESIZE-OUTAGE-PACKUMENT, BRANCH-INVOKE-FRESH-EVALUATE-INDEPENDENCE-HEALTH
/// Contract: Fresh dispatch succeeds across ResolvePackage (CacheOnly & DefaultHedged), SynthesizeOutagePackument, and EvaluateIndependenceHealth (including (DefaultHedged, MemoryOnly) secret_custody_class alignment).
/// Arrange: wired DefaultHedged stage and CacheOnly stage plus valid Fresh requests for ResolvePackage, SynthesizeOutagePackument, and EvaluateIndependenceHealth with (DefaultHedged, MemoryOnly).
/// Act: invoke the stages across all four Fresh requests.
/// Assert: all four return Ok(ResolutionStageOutput) matching expected_output_form with dist_tags_best_effort == true, active_probe_verified == true, and overall_ready == true.
#[test]
fn invoke_fresh_resolve_outage_and_health_alignment_succeed() -> Result<(), String> {
    // Arrange
    let hedged_stage = make_wired_stage(true)?;
    let cache_stage = make_cache_only_stage()?;
    let cache_resolve_form = ResolutionStageInputForm::ResolvePackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let cache_resolve_out = ResolutionStageOutputForm::ResolvedPackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let cache_resolve_params = ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                consent_state: Some(build_resolution_consent_state(
                    ResolutionConsentStateConstructorParamsOverrides {
                        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                        automatic_grant_requests_consented: Some(false),
                        ciphertext_prefetch_consented: Some(false),
                        first_run_doubling_disclosed: Some(false),
                    },
                )),
                hedge_policy: Some(build_resolution_hedge_deadline_policy(
                    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                        ..ResolutionHedgeDeadlinePolicyConstructorParamsOverrides::default()
                    },
                )),
                grant_batch_policy: Some(None),
                prefetch_policy: Some(None),
                health_probe_policy: Some(build_resolution_health_probe_policy(
                    ResolutionHealthProbePolicyConstructorParamsOverrides {
                        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                        ..ResolutionHealthProbePolicyConstructorParamsOverrides::default()
                    },
                )),
                finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                admitted_release_set_form: Some(None),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: cache_resolve_form,
        expected_output_form: cache_resolve_out,
    };
    let cache_resolve_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                ResolvePackageInputOverrides {
                    input_form: Some(cache_resolve_form),
                    hash_card: Some(None),
                    release_set: Some(None),
                    requester_principal: Some(None),
                    ..ResolvePackageInputOverrides::default()
                },
            )),
        ))),
    });
    let hedged_resolve_form = ResolutionStageInputForm::ResolvePackageHedged {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let hedged_resolve_out = ResolutionStageOutputForm::ResolvedPackageHedged {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        non_blocking_upstream_serve: true,
    };
    let hedged_resolve_params = ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: hedged_resolve_form,
        expected_output_form: hedged_resolve_out,
    };
    let hedged_resolve_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                ResolvePackageInputOverrides {
                    input_form: Some(hedged_resolve_form),
                    ..ResolvePackageInputOverrides::default()
                },
            )),
        ))),
    });
    let outage_form = ResolutionStageInputForm::SynthesizeOutagePackument {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let outage_out = ResolutionStageOutputForm::SynthesizedOutagePackument {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        dist_tags_best_effort: true,
    };
    let outage_params = ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                operation_kind: Some(ResolutionStageOperationKind::SynthesizeOutagePackument),
                finality_mode: Some(ResolutionStageFinalityMode::Resumable),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: outage_form,
        expected_output_form: outage_out,
    };
    let outage_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::SynthesizeOutagePackument),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::SynthesizeOutagePackument(
                build_synthesize_outage_packument_input(SynthesizeOutagePackumentInputOverrides {
                    input_form: Some(outage_form),
                    ..SynthesizeOutagePackumentInputOverrides::default()
                }),
            ),
        ))),
    });
    let health_mem_form = ResolutionStageInputForm::EvaluateIndependenceHealth {
        operating_mode: ResolutionOperatingMode::DefaultHedged,
        tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        secret_custody_class: SecretCustodyClass::MemoryOnly,
    };
    let health_out = ResolutionStageOutputForm::EvaluatedIndependenceHealth {
        operating_mode: ResolutionOperatingMode::DefaultHedged,
        active_probe_verified: true,
    };
    let health_params = ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
                finality_mode: Some(ResolutionStageFinalityMode::Resumable),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: health_mem_form,
        expected_output_form: health_out,
    };
    let health_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::EvaluateIndependenceHealth(
                build_evaluate_independence_health_input(
                    EvaluateIndependenceHealthInputOverrides {
                        input_form: Some(health_mem_form),
                        probe_components: Some(BTreeSet::from(HealthProbeComponent::ALL)),
                        ..EvaluateIndependenceHealthInputOverrides::default()
                    },
                ),
            ),
        ))),
    });

    // Act
    let cache_res = run_future(cache_stage.invoke(cache_resolve_params, cache_resolve_payload))?;
    let hedged_res =
        run_future(hedged_stage.invoke(hedged_resolve_params, hedged_resolve_payload))?;
    let outage_res = run_future(hedged_stage.invoke(outage_params, outage_payload))?;
    let health_res = run_future(hedged_stage.invoke(health_params, health_payload))?;

    // Assert
    let cache_out = cache_res.map_err(|err| format!("cache resolve failed: {err}"))?;
    assert_eq!(cache_out.output_form(), cache_resolve_out);
    assert!(matches!(
        cache_out,
        ResolutionStageOutput::ResolvedPackage(_)
    ));
    let hedged_out = hedged_res.map_err(|err| format!("hedged resolve failed: {err}"))?;
    assert_eq!(hedged_out.output_form(), hedged_resolve_out);
    assert!(matches!(
        hedged_out,
        ResolutionStageOutput::ResolvedPackage(_)
    ));
    let outage_output = outage_res.map_err(|err| format!("outage failed: {err}"))?;
    assert_eq!(outage_output.output_form(), outage_out);
    assert!(matches!(
        outage_output,
        ResolutionStageOutput::SynthesizedOutagePackument(ref out)
            if out.dist_tags_best_effort()
    ));
    let health_output = health_res.map_err(|err| format!("health failed: {err}"))?;
    assert_eq!(health_output.output_form(), health_out);
    assert!(matches!(
        health_output,
        ResolutionStageOutput::EvaluatedIndependenceHealth(ref out)
            if out.overall_ready()
    ));
    Ok(())
} // invoke_fresh_resolve_outage_and_health_alignment_succeed
