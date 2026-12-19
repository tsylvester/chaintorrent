//! Reusable four-slot producer-contract test runner [`run_chain_forms_producer_contract`] over [`super::call_chain_forms`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};

use crate::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use crate::declaration::{
    ChainExtractIntentInputForms, ChainFormsDeclaration, ChainFormsIdentifier,
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainFormsOperationOutputForms,
};
use crate::port::{
    AssembleSignedIntentInput, ChainFormsInput, ChainFormsInvocationEnvelope,
    ChainFormsOperationParams, IntentDeploymentAllocationAttachment,
};

use super::call_chain_forms;
use super::dispatch::operation_kind_for_params;
use super::interface::{ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload};
use super::interface_contract::{
    ChainFormsProducerContractCheck, ChainFormsProducerContractDeps,
    ChainFormsProducerContractError, ChainFormsProducerContractParams,
    ChainFormsProducerContractPayload, ChainFormsProducerContractReturn,
    ChainFormsProducerContractSuccessReturn, ChainFormsProducerRegressionCase,
    InternalProducerCountReturn, InternalProducerUnitReturn, InternalSeedStrategy,
};
use super::mock_contract_fmt::{
    try_clone_signed_intent_for_test, try_clone_valid_attachments, try_clone_valid_input,
};
use super::mock_producer_verify::{ProducerOutputCheckContext, verify_output_pair};
use super::mock_samples::arb_principal_derivation_seed;
use super::mock_samples_intent::{
    arb_assemble_signed_intent_seed, arb_extract_signed_intent_seed, arb_unsigned_intent_seed,
};
use super::mock_samples_statement::arb_statement_transcript_seed;

fn compute_expected_output_forms(
    identifier: ChainFormsIdentifier,
    operation_params: &ChainFormsOperationParams,
    input: &ChainFormsInput,
) -> Option<ChainFormsOperationOutputForms> {
    let declaration = ChainFormsDeclaration::for_identifier(identifier);
    let (plan_params, input_forms, single_use_inspection) = match operation_params {
        ChainFormsOperationParams::DerivePrincipal(op) => (
            op.plan_params,
            ChainFormsOperationInputForms::DerivePrincipal(op.input_forms),
            ChainFormsSingleUseInspection::FoldDeclarationOnly,
        ),
        ChainFormsOperationParams::EncodeStatementTranscript(op) => (
            op.plan_params,
            ChainFormsOperationInputForms::EncodeStatementTranscript(op.input_forms),
            ChainFormsSingleUseInspection::FoldDeclarationOnly,
        ),
        ChainFormsOperationParams::EncodeUnsignedIntentTranscript(op) => {
            let inspection = match input {
                ChainFormsInput::EncodeUnsignedIntentTranscript(boxed) => {
                    match &boxed.single_use_attachments.deployment_allocation {
                        IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
                            ChainFormsSingleUseInspection::ReceiptWrapper(wrapper.form_descriptor())
                        }
                        IntentDeploymentAllocationAttachment::Absent => {
                            ChainFormsSingleUseInspection::FoldDeclarationOnly
                        }
                    }
                }
                ChainFormsInput::DerivePrincipal(_)
                | ChainFormsInput::EncodeStatementTranscript(_)
                | ChainFormsInput::AssembleSignedIntent(_)
                | ChainFormsInput::ExtractSignedIntentTranscript(_) => {
                    ChainFormsSingleUseInspection::FoldDeclarationOnly
                }
            };
            (
                op.plan_params,
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(op.input_forms),
                inspection,
            )
        }
        ChainFormsOperationParams::AssembleSignedIntent(op) => (
            op.plan_params,
            ChainFormsOperationInputForms::AssembleSignedIntent(op.input_forms),
            ChainFormsSingleUseInspection::FoldDeclarationOnly,
        ),
        ChainFormsOperationParams::ExtractSignedIntentTranscript(op) => (
            op.plan_params,
            ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                ChainExtractIntentInputForms {
                    signed_intent_form: op.accepted_signed_intent_form,
                    word_layout: op.plan_params.expected_word_layout,
                    caip2_namespace: op.plan_params.expected_caip2_namespace,
                    principal_form: op.plan_params.expected_principal_form,
                },
            ),
            ChainFormsSingleUseInspection::FoldDeclarationOnly,
        ),
    };
    accept_chain_forms(
        &ChainFormsAcceptanceDeps,
        ChainFormsAcceptanceParams {
            declaration,
            plan_params,
        },
        ChainFormsAcceptancePayload {
            input_forms,
            single_use_inspection,
        },
    )
    .ok()
}

fn verify_producer_execution(
    call_deps: &ChainFormsCallDeps,
    identifier: ChainFormsIdentifier,
    check: ChainFormsProducerContractCheck,
    operation_params: ChainFormsOperationParams,
    stage_key: StageIdempotencyKey,
    primary_input: ChainFormsInput,
    second_input: ChainFormsInput,
) -> InternalProducerUnitReturn {
    let operation = operation_kind_for_params(&operation_params);
    let Some(expected_forms) =
        compute_expected_output_forms(identifier, &operation_params, &primary_input)
    else {
        return Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
            check,
            identifier,
            operation,
        });
    };

    let expected_unsigned_attachments = match &primary_input {
        ChainFormsInput::EncodeUnsignedIntentTranscript(u) => {
            try_clone_valid_attachments(&u.single_use_attachments)
        }
        ChainFormsInput::DerivePrincipal(_)
        | ChainFormsInput::EncodeStatementTranscript(_)
        | ChainFormsInput::AssembleSignedIntent(_)
        | ChainFormsInput::ExtractSignedIntentTranscript(_) => None,
    };
    let expected_extracted_signed = match &primary_input {
        ChainFormsInput::ExtractSignedIntentTranscript(e) => {
            try_clone_signed_intent_for_test(&e.signed_intent)
        }
        ChainFormsInput::DerivePrincipal(_)
        | ChainFormsInput::EncodeStatementTranscript(_)
        | ChainFormsInput::EncodeUnsignedIntentTranscript(_)
        | ChainFormsInput::AssembleSignedIntent(_) => None,
    };

    let first_out = call_chain_forms(
        call_deps,
        ChainFormsCallParams {
            identifier,
            operation_params,
        },
        ChainFormsCallPayload {
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(primary_input),
        },
    )
    .map_err(
        |source| ChainFormsProducerContractError::AcceptedInputRefused {
            check,
            identifier,
            operation,
            source,
        },
    )?;

    let second_out = call_chain_forms(
        call_deps,
        ChainFormsCallParams {
            identifier,
            operation_params,
        },
        ChainFormsCallPayload {
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(second_input),
        },
    )
    .map_err(
        |source| ChainFormsProducerContractError::AcceptedInputRefused {
            check,
            identifier,
            operation,
            source,
        },
    )?;

    verify_output_pair(
        ProducerOutputCheckContext {
            identifier,
            check,
            operation,
            expected_forms,
        },
        first_out,
        second_out,
        expected_unsigned_attachments,
        expected_extracted_signed,
    )
}

fn verify_persisted_regression(
    call_deps: &ChainFormsCallDeps,
    identifier: ChainFormsIdentifier,
    reg_case: ChainFormsProducerRegressionCase,
) -> InternalProducerUnitReturn {
    let operation = operation_kind_for_params(&reg_case.operation_params);
    let Some(second_input) = try_clone_valid_input(&reg_case.input) else {
        return Err(
            ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated {
                check: reg_case.check,
                identifier,
                operation,
            },
        );
    };
    verify_producer_execution(
        call_deps,
        identifier,
        reg_case.check,
        reg_case.operation_params,
        reg_case.idempotency_key,
        reg_case.input,
        second_input,
    )
}

fn increment_cases(cases_verified: usize) -> InternalProducerCountReturn {
    cases_verified
        .checked_add(1)
        .ok_or(ChainFormsProducerContractError::CaseCountOverflow { cases_verified })
}

fn run_seeded_strategy<S, F>(
    params: ChainFormsProducerContractParams,
    check: ChainFormsProducerContractCheck,
    operation: ChainFormsOperationKind,
    strategy: InternalSeedStrategy<S>,
    check_fn: F,
    mut cases_verified: usize,
) -> ChainFormsProducerContractReturn
where
    S: Clone + std::fmt::Debug + 'static,
    F: Fn(&S) -> InternalProducerUnitReturn,
{
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let run_result = runner.run(&strategy, |seed| {
        check_fn(&seed).map_err(|err| TestCaseError::fail(err.to_string()))
    });
    match run_result {
        Ok(()) => {
            for _ in 0..params.proptest_cases {
                cases_verified = increment_cases(cases_verified)?;
            }
            Ok(ChainFormsProducerContractSuccessReturn {
                identifier: params.declaration.identifier,
                cases_verified,
            })
        }
        Err(TestError::Fail(_reason, shrunk_seed)) => {
            check_fn(&shrunk_seed)?;
            Err(
                ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
                    check,
                    identifier: params.declaration.identifier,
                    operation,
                },
            )
        }
        Err(TestError::Abort(_reason)) => {
            Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
                check,
                identifier: params.declaration.identifier,
                operation,
            })
        }
    }
}

/// Executes the reusable four-slot `chain-forms-port` producer-contract runner replaying persisted regressions before seeded multi-sample verification across all five operations (`CR-09`, `LC-13`).
pub fn run_chain_forms_producer_contract(
    deps: &ChainFormsProducerContractDeps,
    params: ChainFormsProducerContractParams,
    payload: ChainFormsProducerContractPayload,
) -> ChainFormsProducerContractReturn {
    let identifier = params.declaration.identifier;
    params.declaration.validate().map_err(|source| {
        ChainFormsProducerContractError::InvalidMemberDeclaration { identifier, source }
    })?;
    if params.proptest_cases == 0 {
        return Err(ChainFormsProducerContractError::ZeroProptestCases { identifier });
    }

    let call_deps = ChainFormsCallDeps {
        members: BTreeMap::from([(identifier, Arc::clone(&deps.member))]),
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let mut cases_verified: usize = 0;

    for reg_case in payload.regression_cases {
        verify_persisted_regression(&call_deps, identifier, reg_case)?;
        cases_verified = increment_cases(cases_verified)?;
    }

    cases_verified = run_seeded_strategy(
        params,
        ChainFormsProducerContractCheck::PrincipalDerivation,
        ChainFormsOperationKind::DerivePrincipal,
        arb_principal_derivation_seed(params.declaration),
        |seed| {
            verify_producer_execution(
                &call_deps,
                identifier,
                ChainFormsProducerContractCheck::PrincipalDerivation,
                ChainFormsOperationParams::DerivePrincipal(seed.params),
                stage_key,
                ChainFormsInput::DerivePrincipal(seed.input.clone()),
                ChainFormsInput::DerivePrincipal(seed.input.clone()),
            )
        },
        cases_verified,
    )?
    .cases_verified;

    cases_verified = run_seeded_strategy(
        params,
        ChainFormsProducerContractCheck::StatementTranscriptFrame,
        ChainFormsOperationKind::EncodeStatementTranscript,
        arb_statement_transcript_seed(params.declaration),
        |seed| {
            verify_producer_execution(
                &call_deps,
                identifier,
                ChainFormsProducerContractCheck::StatementTranscriptFrame,
                ChainFormsOperationParams::EncodeStatementTranscript(seed.params),
                stage_key,
                ChainFormsInput::EncodeStatementTranscript(seed.input.clone()),
                ChainFormsInput::EncodeStatementTranscript(seed.input.clone()),
            )
        },
        cases_verified,
    )?
    .cases_verified;

    cases_verified = run_seeded_strategy(
        params,
        ChainFormsProducerContractCheck::UnsignedIntentDigest,
        ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
        arb_unsigned_intent_seed(params.declaration),
        |seed| {
            verify_producer_execution(
                &call_deps,
                identifier,
                ChainFormsProducerContractCheck::UnsignedIntentDigest,
                ChainFormsOperationParams::EncodeUnsignedIntentTranscript(seed.params),
                stage_key,
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(seed.instantiate_input())),
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(seed.instantiate_input())),
            )
        },
        cases_verified,
    )?
    .cases_verified;

    cases_verified = run_seeded_strategy(
        params,
        ChainFormsProducerContractCheck::SignedIntentAssembly,
        ChainFormsOperationKind::AssembleSignedIntent,
        arb_assemble_signed_intent_seed(params.declaration),
        |seed| {
            let re_signed = AssembleSignedIntentInput {
                intent_transcript: seed.input.intent_transcript.clone(),
                signer_key_commitment: seed.input.signer_key_commitment.clone(),
                signer_scheme: seed.input.signer_scheme,
                signature_bytes: seed.alt_signature_bytes.clone(),
            };
            verify_producer_execution(
                &call_deps,
                identifier,
                ChainFormsProducerContractCheck::SignedIntentAssembly,
                ChainFormsOperationParams::AssembleSignedIntent(seed.params),
                stage_key,
                ChainFormsInput::AssembleSignedIntent(seed.input.clone()),
                ChainFormsInput::AssembleSignedIntent(re_signed),
            )
        },
        cases_verified,
    )?
    .cases_verified;

    cases_verified = run_seeded_strategy(
        params,
        ChainFormsProducerContractCheck::IntentTranscriptExtraction,
        ChainFormsOperationKind::ExtractSignedIntentTranscript,
        arb_extract_signed_intent_seed(params.declaration),
        |seed| {
            verify_producer_execution(
                &call_deps,
                identifier,
                ChainFormsProducerContractCheck::IntentTranscriptExtraction,
                ChainFormsOperationParams::ExtractSignedIntentTranscript(seed.params),
                stage_key,
                ChainFormsInput::ExtractSignedIntentTranscript(seed.instantiate_input()),
                ChainFormsInput::ExtractSignedIntentTranscript(seed.instantiate_input()),
            )
        },
        cases_verified,
    )?
    .cases_verified;

    Ok(ChainFormsProducerContractSuccessReturn {
        identifier,
        cases_verified,
    })
}
