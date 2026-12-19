//! Reusable four-slot consumer-contract test runner [`run_chain_forms_consumer_contract`] over [`super::call_chain_forms`] and `dyn IChainFormsPort`.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use crate::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanParamsOverrides,
    build_chain_forms_plan_params,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorContext, ChainFormsMemberContext,
    ChainFormsRefusalDetail, ChainFormsStageKeyContext,
};
use crate::port::{
    AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentParamsOverrides,
    AssembleSignedIntentPayload, DerivePrincipalInvocationEnvelope, DerivePrincipalParamsOverrides,
    DerivePrincipalPayload, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptParamsOverrides, EncodeStatementTranscriptPayload,
    EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptInvocationEnvelope, ExtractSignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptPayload, IChainFormsPort, build_assemble_signed_intent_params,
    build_derive_principal_params, build_encode_statement_transcript_params,
    build_encode_unsigned_intent_transcript_params, build_extract_signed_intent_transcript_params,
};

use super::call_chain_forms;
use super::dispatch::operation_kind_for_params;
use super::interface::{ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload};
use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractDeps,
    ChainFormsConsumerContractError, ChainFormsConsumerContractParams,
    ChainFormsConsumerContractPayload, ChainFormsConsumerContractReturn,
    ChainFormsConsumerContractSuccessReturn, ChainFormsConsumerRegressionCase,
    InternalConsumerCountReturn, InternalConsumerUnitReturn, InternalSeedStrategy,
};
use super::mock_consumer_cases::build_accepted_boundary_cases;
use super::mock_consumer_limits::{
    build_accepted_signature_boundary_cases, build_outside_declared_limits_cases,
    build_stateless_resume_cases,
};
use super::mock_consumer_malformed::run_all_seeded_malformed_checks;
use super::mock_consumer_unaccepted::build_unaccepted_descriptor_cases;
use super::mock_contract_fmt::{
    SingleUseExpectationSnapshot, snapshot_envelope_single_use,
    verify_recovered_single_use_snapshots,
};

pub(super) fn increment_consumer_cases(cases_verified: usize) -> InternalConsumerCountReturn {
    cases_verified
        .checked_add(1)
        .ok_or(ChainFormsConsumerContractError::CaseCountOverflow { cases_verified })
}

struct ConsumerRefusalCheckSpec {
    check: ChainFormsConsumerContractCheck,
    identifier: ChainFormsIdentifier,
    operation: ChainFormsOperationKind,
    stage_key: StageIdempotencyKey,
    expected_disposition: ChainFormsDisposition,
    require_key_mismatch: bool,
    expected_single_use_count: usize,
}

fn verify_refusal_error(
    spec: ConsumerRefusalCheckSpec,
    snapshots: &[SingleUseExpectationSnapshot],
    actual_error: ChainFormsError,
) -> InternalConsumerUnitReturn {
    let expected_context = ChainFormsErrorContext {
        member: ChainFormsMemberContext::Selected(spec.identifier),
        operation: spec.operation,
        stage_key: ChainFormsStageKeyContext::Bound(spec.stage_key),
    };
    if actual_error.disposition() != spec.expected_disposition
        || actual_error.context() != expected_context
        || (spec.require_key_mismatch
            && actual_error.refusal_detail() != Some(&ChainFormsRefusalDetail::KeyPayloadMismatch))
    {
        return Err(
            ChainFormsConsumerContractError::UnexpectedErrorDispositionOrContext {
                check: spec.check,
                identifier: spec.identifier,
                operation: spec.operation,
                expected_disposition: spec.expected_disposition,
                actual_error,
            },
        );
    }
    if !verify_recovered_single_use_snapshots(
        spec.expected_single_use_count,
        snapshots,
        actual_error.unconsumed_single_use_inputs(),
    ) {
        return Err(
            ChainFormsConsumerContractError::UnconsumedSingleUseRecoveryMismatch {
                check: spec.check,
                identifier: spec.identifier,
                operation: spec.operation,
                expected_inputs: spec.expected_single_use_count,
                actual_error,
            },
        );
    }
    Ok(())
}

pub(super) fn verify_consumer_case(
    call_deps: &ChainFormsCallDeps,
    identifier: ChainFormsIdentifier,
    reg_case: ChainFormsConsumerRegressionCase,
) -> InternalConsumerUnitReturn {
    let operation = operation_kind_for_params(&reg_case.operation_params);
    let snapshots = snapshot_envelope_single_use(&reg_case.envelope);
    let outcome = call_chain_forms(
        call_deps,
        ChainFormsCallParams {
            identifier,
            operation_params: reg_case.operation_params,
        },
        ChainFormsCallPayload {
            idempotency_key: reg_case.idempotency_key,
            envelope: reg_case.envelope,
        },
    );
    match reg_case.check {
        ChainFormsConsumerContractCheck::AcceptedFormsAndBounds => match outcome {
            Ok(_) => Ok(()),
            Err(source) => Err(
                ChainFormsConsumerContractError::AcceptedBoundarySampleRefused {
                    check: ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
                    identifier,
                    operation,
                    source,
                },
            ),
        },
        ChainFormsConsumerContractCheck::UnacceptedDescriptorVariants
        | ChainFormsConsumerContractCheck::OutsideDeclaredLimits => match outcome {
            Ok(_) => Err(
                ChainFormsConsumerContractError::UnacceptedFormOrBoundAdmitted {
                    check: reg_case.check,
                    identifier,
                    operation,
                },
            ),
            Err(actual_error) => verify_refusal_error(
                ConsumerRefusalCheckSpec {
                    check: reg_case.check,
                    identifier,
                    operation,
                    stage_key: reg_case.idempotency_key,
                    expected_disposition: ChainFormsDisposition::ValueRefusal,
                    require_key_mismatch: false,
                    expected_single_use_count: reg_case.expected_single_use_count,
                },
                &snapshots,
                actual_error,
            ),
        },
        ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal => match outcome {
            Ok(_) => Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check: reg_case.check,
                    identifier,
                    operation,
                },
            ),
            Err(actual_error) => verify_refusal_error(
                ConsumerRefusalCheckSpec {
                    check: reg_case.check,
                    identifier,
                    operation,
                    stage_key: reg_case.idempotency_key,
                    expected_disposition: ChainFormsDisposition::ValueRefusal,
                    require_key_mismatch: false,
                    expected_single_use_count: reg_case.expected_single_use_count,
                },
                &snapshots,
                actual_error,
            ),
        },
        ChainFormsConsumerContractCheck::StatelessResumeKeyMismatch => match outcome {
            Ok(_) => Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check: reg_case.check,
                    identifier,
                    operation,
                },
            ),
            Err(actual_error) => verify_refusal_error(
                ConsumerRefusalCheckSpec {
                    check: reg_case.check,
                    identifier,
                    operation,
                    stage_key: reg_case.idempotency_key,
                    expected_disposition: ChainFormsDisposition::PreEffectFailure,
                    require_key_mismatch: true,
                    expected_single_use_count: 0,
                },
                &snapshots,
                actual_error,
            ),
        },
    }
}

fn verify_direct_member_resume_by_key(
    member: &dyn IChainFormsPort,
    identifier: ChainFormsIdentifier,
    stage_key: StageIdempotencyKey,
    mut cases_verified: usize,
) -> InternalConsumerCountReturn {
    let release_form = match identifier {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(identifier),
        release_compatibility_form: Some(release_form),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let check = ChainFormsConsumerContractCheck::StatelessResumeKeyMismatch;
    let empty_snaps: [SingleUseExpectationSnapshot; 0] = [];

    let r1 = member.derive_principal(
        build_derive_principal_params(DerivePrincipalParamsOverrides {
            plan_params: Some(plan_params),
            expected_identity_form: Some(identifier.identity_form()),
            ..DerivePrincipalParamsOverrides::default()
        }),
        DerivePrincipalPayload {
            idempotency_key: stage_key,
            envelope: DerivePrincipalInvocationEnvelope::ResumeByKey,
        },
    );
    match r1 {
        Ok(_) => {
            return Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check,
                    identifier,
                    operation: ChainFormsOperationKind::DerivePrincipal,
                },
            );
        }
        Err(err) => verify_refusal_error(
            ConsumerRefusalCheckSpec {
                check,
                identifier,
                operation: ChainFormsOperationKind::DerivePrincipal,
                stage_key,
                expected_disposition: ChainFormsDisposition::PreEffectFailure,
                require_key_mismatch: true,
                expected_single_use_count: 0,
            },
            &empty_snaps,
            err,
        )?,
    }
    cases_verified = increment_consumer_cases(cases_verified)?;

    let r2 = member.encode_statement_transcript(
        build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            ..EncodeStatementTranscriptParamsOverrides::default()
        }),
        EncodeStatementTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeStatementTranscriptInvocationEnvelope::ResumeByKey,
        },
    );
    match r2 {
        Ok(_) => {
            return Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check,
                    identifier,
                    operation: ChainFormsOperationKind::EncodeStatementTranscript,
                },
            );
        }
        Err(err) => verify_refusal_error(
            ConsumerRefusalCheckSpec {
                check,
                identifier,
                operation: ChainFormsOperationKind::EncodeStatementTranscript,
                stage_key,
                expected_disposition: ChainFormsDisposition::PreEffectFailure,
                require_key_mismatch: true,
                expected_single_use_count: 0,
            },
            &empty_snaps,
            err,
        )?,
    }
    cases_verified = increment_consumer_cases(cases_verified)?;

    let r3 = member.encode_unsigned_intent_transcript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
            },
        ),
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::ResumeByKey,
        },
    );
    match r3 {
        Ok(_) => {
            return Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check,
                    identifier,
                    operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                },
            );
        }
        Err(err) => verify_refusal_error(
            ConsumerRefusalCheckSpec {
                check,
                identifier,
                operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                stage_key,
                expected_disposition: ChainFormsDisposition::PreEffectFailure,
                require_key_mismatch: true,
                expected_single_use_count: 0,
            },
            &empty_snaps,
            err,
        )?,
    }
    cases_verified = increment_consumer_cases(cases_verified)?;

    let r4 = member.assemble_signed_intent(
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            plan_params: Some(plan_params),
            expected_signed_intent_form: Some(identifier.signed_intent_form()),
            ..AssembleSignedIntentParamsOverrides::default()
        }),
        AssembleSignedIntentPayload {
            idempotency_key: stage_key,
            envelope: AssembleSignedIntentInvocationEnvelope::ResumeByKey,
        },
    );
    match r4 {
        Ok(_) => {
            return Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check,
                    identifier,
                    operation: ChainFormsOperationKind::AssembleSignedIntent,
                },
            );
        }
        Err(err) => verify_refusal_error(
            ConsumerRefusalCheckSpec {
                check,
                identifier,
                operation: ChainFormsOperationKind::AssembleSignedIntent,
                stage_key,
                expected_disposition: ChainFormsDisposition::PreEffectFailure,
                require_key_mismatch: true,
                expected_single_use_count: 0,
            },
            &empty_snaps,
            err,
        )?,
    }
    cases_verified = increment_consumer_cases(cases_verified)?;

    let r5 = member.extract_signed_intent_transcript(
        build_extract_signed_intent_transcript_params(
            ExtractSignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                accepted_signed_intent_form: Some(identifier.signed_intent_form()),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
            },
        ),
        ExtractSignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: ExtractSignedIntentTranscriptInvocationEnvelope::ResumeByKey,
        },
    );
    match r5 {
        Ok(_) => {
            return Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check,
                    identifier,
                    operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
                },
            );
        }
        Err(err) => verify_refusal_error(
            ConsumerRefusalCheckSpec {
                check,
                identifier,
                operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
                stage_key,
                expected_disposition: ChainFormsDisposition::PreEffectFailure,
                require_key_mismatch: true,
                expected_single_use_count: 0,
            },
            &empty_snaps,
            err,
        )?,
    }
    increment_consumer_cases(cases_verified)
}

pub(super) fn run_seeded_malformed_strategy<S, F>(
    call_deps: &ChainFormsCallDeps,
    params: ChainFormsConsumerContractParams,
    strategy: InternalSeedStrategy<S>,
    make_case: F,
    mut cases_verified: usize,
) -> InternalConsumerCountReturn
where
    S: std::fmt::Debug + 'static,
    F: Fn(S) -> ChainFormsConsumerRegressionCase,
{
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let identifier = params.declaration.identifier;
    let run_result = runner.run(&strategy, |sample| {
        let reg_case = make_case(sample);
        verify_consumer_case(call_deps, identifier, reg_case)
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    match run_result {
        Ok(()) => {
            for _ in 0..params.proptest_cases {
                cases_verified = increment_consumer_cases(cases_verified)?;
            }
            Ok(cases_verified)
        }
        Err(TestError::Fail(_reason, shrunk_sample)) => {
            let reg_case = make_case(shrunk_sample);
            let operation = operation_kind_for_params(&reg_case.operation_params);
            verify_consumer_case(call_deps, identifier, reg_case)?;
            Err(
                ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                    check: ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal,
                    identifier,
                    operation,
                },
            )
        }
        Err(TestError::Abort(_reason)) => Err(
            ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
                check: ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal,
                identifier,
                operation: ChainFormsOperationKind::DerivePrincipal,
            },
        ),
    }
}

/// Executes the reusable four-slot `chain-forms-port` consumer-contract runner verifying persisted regressions, exact lower/upper bounds, unaccepted closed descriptor variants, out-of-bound refusals, shrinking `arb_malformed_*` refusals, stateless `ResumeByKey` refusals, and pre-effect single-use move recovery (`CR-09`, `LC-13`).
pub fn run_chain_forms_consumer_contract(
    deps: &ChainFormsConsumerContractDeps,
    params: ChainFormsConsumerContractParams,
    payload: ChainFormsConsumerContractPayload,
) -> ChainFormsConsumerContractReturn {
    let identifier = params.declaration.identifier;
    params.declaration.validate().map_err(|source| {
        ChainFormsConsumerContractError::InvalidMemberDeclaration { identifier, source }
    })?;
    if params.proptest_cases == 0 {
        return Err(ChainFormsConsumerContractError::ZeroProptestCases { identifier });
    }

    let call_deps = ChainFormsCallDeps {
        members: BTreeMap::from([(identifier, Arc::clone(&deps.member))]),
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let mut cases_verified: usize = 0;

    for reg_case in payload.regression_cases {
        verify_consumer_case(&call_deps, identifier, reg_case)?;
        cases_verified = increment_consumer_cases(cases_verified)?;
    }

    for accepted_case in build_accepted_boundary_cases(params.declaration, stage_key) {
        verify_consumer_case(&call_deps, identifier, accepted_case)?;
        cases_verified = increment_consumer_cases(cases_verified)?;
    }

    for sig_bound_case in build_accepted_signature_boundary_cases(params.declaration, stage_key) {
        verify_consumer_case(&call_deps, identifier, sig_bound_case)?;
        cases_verified = increment_consumer_cases(cases_verified)?;
    }

    for unaccepted_case in build_unaccepted_descriptor_cases(params.declaration, stage_key) {
        verify_consumer_case(&call_deps, identifier, unaccepted_case)?;
        cases_verified = increment_consumer_cases(cases_verified)?;
    }

    for outside_case in build_outside_declared_limits_cases(params.declaration, stage_key) {
        verify_consumer_case(&call_deps, identifier, outside_case)?;
        cases_verified = increment_consumer_cases(cases_verified)?;
    }

    cases_verified =
        run_all_seeded_malformed_checks(&call_deps, params, stage_key, cases_verified)?;

    for resume_case in build_stateless_resume_cases(identifier, stage_key) {
        verify_consumer_case(&call_deps, identifier, resume_case)?;
        cases_verified = increment_consumer_cases(cases_verified)?;
    }

    cases_verified = verify_direct_member_resume_by_key(
        deps.member.as_ref(),
        identifier,
        stage_key,
        cases_verified,
    )?;

    Ok(ChainFormsConsumerContractSuccessReturn {
        identifier,
        cases_verified,
    })
}
