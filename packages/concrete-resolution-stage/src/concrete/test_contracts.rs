//! Producer-contract and consumer-contract conformance tests executing `run_resolution_stage_producer_contract` and `run_resolution_stage_consumer_contract` against [`super::HedgedResolutionStage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor, build_signed_intent_product,
};
use resolution_stage_port::call::{
    ResolutionStageCallDeps, ResolutionStageCallDepsOverrides,
    ResolutionStageConsumerContractParams, ResolutionStageConsumerMalformedCase,
    ResolutionStageProducerContractParams, build_resolution_stage_call_deps,
    run_resolution_stage_consumer_contract, run_resolution_stage_producer_contract,
};
use resolution_stage_port::declaration::{
    EnqueueGrantRequestBatchInputOverrides, ResolutionOperatingMode, ResolutionStageCallParams,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFinalityMode,
    ResolutionStageFreshInput, ResolutionStageIdentifier, ResolutionStageInputForm,
    ResolutionStageInvocationEnvelope, ResolutionStageOperationKind, ResolutionStageOutputForm,
    ResolutionStagePayloadOverrides, ResolutionStagePlanParametersConstructorParamsOverrides,
    ResolutionStagePortParams, build_enqueue_grant_request_batch_input,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
    build_resolution_stage_plan_parameters,
};
use resolution_stage_port::port::IResolutionStagePort;

use crate::declaration::hedged_resolution_member_declaration;

use super::test_harness_local::run_future;
use super::test_harness_store::make_wired_stage;

fn make_contract_call_deps() -> Result<ResolutionStageCallDeps, String> {
    let stage = make_wired_stage(true)?;
    let port: Box<dyn IResolutionStagePort> = Box::new(stage);
    Ok(build_resolution_stage_call_deps(
        BTreeMap::from([(ResolutionStageIdentifier::HedgedResolution, port)]),
        ResolutionStageCallDepsOverrides::default(),
    ))
}

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, XA-03@v3, XA-04, BRANCH-INVOKE-FRESH-RESOLVE-PACKAGE, BRANCH-INVOKE-FRESH-SYNTHESIZE-OUTAGE-PACKUMENT, BRANCH-INVOKE-FRESH-ENQUEUE-GRANT-REQUEST-BATCH, BRANCH-INVOKE-FRESH-PREFETCH-SET-MATCH, BRANCH-INVOKE-FRESH-EVALUATE-INDEPENDENCE-HEALTH, BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-SETTLED-REPLAY
/// Contract: HedgedResolutionStage passes run_resolution_stage_producer_contract across every composition-admitted accepted input form and reconcilable ResumeByKey form.
/// Arrange: HedgedResolutionStage wired with real concrete-hashing-ct-merkle, concrete-hashing-blake3-bao, and concrete-chain-forms-evm registered in ResolutionStageCallDeps alongside canonical declaration.
/// Act: execute run_resolution_stage_producer_contract to completion.
/// Assert: contract runner returns Ok(report) with member_id == HedgedResolution, checked_accepted_forms > 0, and checked_resume_cases > 0.
#[test]
fn hedged_resolution_stage_passes_producer_contract() -> Result<(), String> {
    // Arrange
    let declaration = hedged_resolution_member_declaration();
    let deps = make_contract_call_deps()?;

    // Act
    let result = run_future(run_resolution_stage_producer_contract(
        ResolutionStageProducerContractParams {
            member_id: ResolutionStageIdentifier::HedgedResolution,
            declaration: &declaration,
            deps: &deps,
        },
    ))?;

    // Assert
    let report = result.map_err(|failure| format!("producer contract failed: {failure}"))?;
    assert_eq!(
        report.member_id,
        ResolutionStageIdentifier::HedgedResolution
    );
    assert!(report.checked_accepted_forms > 0_usize);
    assert!(report.checked_resume_cases > 0_usize);
    Ok(())
} // hedged_resolution_stage_passes_producer_contract

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, XA-03@v3, XA-04, BRANCH-INVOKE-CACHE-ONLY-FORBIDDEN-OPERATION, BRANCH-INVOKE-ACCEPTANCE-CROSS-SLOT-OR-FORM-REFUSED, BRANCH-INVOKE-ENVELOPE-ALIGNMENT-REFUSED, BRANCH-INVOKE-RESUME-NON-RECONCILABLE-OPERATION-REFUSED, BRANCH-INVOKE-RESUME-FENCING-TOKEN-CONFLICT, BRANCH-INVOKE-RESUME-REPLAYED-FAILURE-SHORT-CIRCUIT
/// Contract: HedgedResolutionStage passes run_resolution_stage_consumer_contract including lower/upper bounds, out-of-bound refusals, SI-20 isolation, envelope/ResumeByKey probes, and an accepted-form malformed payload case preserving single-use SignedIntentProduct recovery.
/// Arrange: HedgedResolutionStage registered in ResolutionStageCallDeps and an accepted-form malformed EnqueueGrantRequestBatch case with empty asset_entries and one SignedIntentProduct.
/// Act: execute run_resolution_stage_consumer_contract to completion.
/// Assert: contract runner returns Ok(report) with positive accepted, refusal, resume, and single-use recovery counts.
#[test]
fn hedged_resolution_stage_passes_consumer_contract() -> Result<(), String> {
    // Arrange
    let declaration = hedged_resolution_member_declaration();
    let deps = make_contract_call_deps()?;
    let input_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let output_form = ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        open_request_authorizes_nothing: true,
    };
    let plan_parameters = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            finality_mode: Some(ResolutionStageFinalityMode::Compensable),
            ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
        },
    );
    let malformed_case = ResolutionStageConsumerMalformedCase {
        params: ResolutionStageCallParams {
            member_id: ResolutionStageIdentifier::HedgedResolution,
            port_params: ResolutionStagePortParams {
                plan_parameters,
                accepted_input_form: input_form,
                expected_output_form: output_form,
            },
        },
        payload: build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    fencing_token: Some(Some(FencingToken::initial())),
                    ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                    build_enqueue_grant_request_batch_input(
                        EnqueueGrantRequestBatchInputOverrides {
                            input_form: Some(input_form),
                            asset_entries: Some(Vec::new()),
                            signed_intents: Some(vec![build_signed_intent_product(
                                Default::default(),
                            )]),
                            ..EnqueueGrantRequestBatchInputOverrides::default()
                        },
                    ),
                ),
            ))),
        }),
    };

    // Act
    let result = run_future(run_resolution_stage_consumer_contract(
        ResolutionStageConsumerContractParams {
            member_id: ResolutionStageIdentifier::HedgedResolution,
            declaration: &declaration,
            deps: &deps,
            malformed_payload_case: Some(malformed_case),
        },
    ))?;

    // Assert
    let report = result.map_err(|failure| format!("consumer contract failed: {failure}"))?;
    assert_eq!(
        report.member_id,
        ResolutionStageIdentifier::HedgedResolution
    );
    assert!(report.checked_accepted_forms > 0_usize);
    assert!(report.checked_refusal_cases > 0_usize);
    assert!(report.checked_resume_cases > 0_usize);
    assert!(report.checked_single_use_recovery_cases > 0_usize);
    Ok(())
} // hedged_resolution_stage_passes_consumer_contract
