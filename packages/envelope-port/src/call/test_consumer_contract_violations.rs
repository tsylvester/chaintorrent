//! Unit and contract-runner tests for [`run_envelope_consumer_contract`] compliant recipient and `Q17g` pairwise verification and whole-error negative/malformed-encoding and single-use `WrapCoinsProduct` move-recovery violation reporting (including `proptest` shrinking).

use std::future::ready;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation,
    EnvelopeStagePlanParams, RecipientWrapPlanParamsOverrides, build_envelope_member_declaration,
    build_recipient_wrap_plan_params,
};
use crate::error::{
    EnvelopeDisposition, EnvelopeError, EnvelopeInfallibleErrorCause,
    EnvelopeInfallibleErrorParams, EnvelopeRefusalKind, EnvelopeUnconsumedSingleUseInputs,
    SampleEnvelopeMemberError, SampleEnvelopeMemberErrorOverrides,
    build_sample_envelope_member_error,
};
use crate::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysInput, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeUnwrapCallFuture,
    EnvelopeUnwrapParams, EnvelopeUnwrapPayload, EnvelopeVerifyPopCallFuture,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeWrapCallFuture, EnvelopeWrapInput,
    EnvelopeWrapParams, EnvelopeWrapPayload, IEnvelopePort, RecipientGenerateKeysInputOverrides,
    RecipientGenerateKeysOutputOverrides, RecipientWrapInputOverrides,
    build_recipient_generate_keys_input, build_recipient_generate_keys_output,
    build_recipient_wrap_input,
};

use super::mock_contract_builders::build_complete_accepted_stage_fixtures_for_declaration;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    EnvelopeCallDeps, EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeConsumerContractCheck,
    EnvelopeConsumerContractDepsOverrides, EnvelopeConsumerContractError,
    EnvelopeConsumerContractFn, EnvelopeConsumerContractParamsOverrides,
    EnvelopeConsumerContractPayloadOverrides, EnvelopeConsumerContractSuccessReturnOverrides,
    EnvelopeConsumerRegressionCaseOverrides, EnvelopeConsumerRegressionSample, EnvelopeMemberMap,
    EnvelopePortHandle, MAX_CONTRACT_FUTURE_POLLS, build_envelope_consumer_contract_deps,
    build_envelope_consumer_contract_params, build_envelope_consumer_contract_payload,
    build_envelope_consumer_contract_success_return, build_envelope_consumer_regression_case,
    build_envelope_malformed_call_case, build_envelope_unaccepted_call_case,
    mock_run_envelope_consumer_contract, run_envelope_consumer_contract,
};

/// Wrapper around [`TestConcreteEnvelopePort`] that behaves compliantly for the first `accept_from_call_index` calls to `generate_keys` and then accepts a malformed/unaccepted call so `proptest` shrinking runs and records `Some(Box<EnvelopeConsumerRegressionCase>)`.
struct DelayedAcceptMalformedPort {
    inner: EnvelopePortHandle,
    generate_keys_calls: AtomicUsize,
    accept_from_call_index: usize,
}

impl IEnvelopePort for DelayedAcceptMalformedPort {
    fn generate_keys<'a>(
        &'a self,
        params: EnvelopeGenerateKeysParams,
        payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        let idx = self.generate_keys_calls.fetch_add(1, Ordering::SeqCst);
        if idx >= self.accept_from_call_index {
            return Box::pin(ready(Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(
                build_recipient_generate_keys_output(
                    RecipientGenerateKeysOutputOverrides::default(),
                ),
            ))));
        }
        self.inner.generate_keys(params, payload)
    }

    fn verify_pop<'a>(
        &'a self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        self.inner.verify_pop(params, payload)
    }

    fn wrap<'a>(
        &'a self,
        params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        self.inner.wrap(params, payload)
    }

    fn unwrap<'a>(
        &'a self,
        params: EnvelopeUnwrapParams,
        payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        self.inner.unwrap(params, payload)
    }
}

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_envelope_consumer_contract satisfies EnvelopeConsumerContractFn, verifies all 8 check phases across recipient MlweCat5 and Q17g pairwise MlKem1024 members (replaying all 6 EnvelopeConsumerRegressionSample arms), and fails closed on unready futures, refused accepted inputs, accepted negative cases (with Some shrunk proptest regression and None deterministic regression), wrong dispositions/refusal kinds, and dropped or corrupted single-use WrapCoinsProduct recovery.
/// Arrange: compliant MlweCat5 and MlKem1024 ports with persisted regressions covering all 6 EnvelopeConsumerRegressionSample variants, plus fault-injected ports for NeverResolve, FailAcceptedCall, AcceptAllNegativeCalls, PreEffectFailureOnNegativeCalls, DropRecoveredWrapCoins, CorruptRecoveredWrapCoins, and DelayedAcceptMalformedPort.
/// Act: run run_envelope_consumer_contract and mock_run_envelope_consumer_contract across compliant and defective ports.
/// Assert: compliant runs return verified_checks_count == 8, mock function returns built default success, and defective ports equal whole expected CallFutureDidNotResolve, AcceptedInputRefused (with opaque MemberSource downcast), NegativeCaseUnexpectedlySucceeded (both None and extracted Some(Box<...>)), UnexpectedFailureDispositionOrCause, and MissingOrCorruptedRecoveredWrapCoins errors.
#[test]
fn run_envelope_consumer_contract_verifies_compliant_members_and_detects_negative_and_recovery_violations()
 {
    // Arrange
    let runner_fn: EnvelopeConsumerContractFn = run_envelope_consumer_contract;
    let mock_fn: EnvelopeConsumerContractFn = mock_run_envelope_consumer_contract;

    let cat5_deps = build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
        call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        )),
        acceptance_deps: None,
    });
    let cat5_params =
        build_envelope_consumer_contract_params(EnvelopeConsumerContractParamsOverrides {
            declaration: None,
            generated_cases_per_slot: Some(1),
        });

    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let wrap_plan = EnvelopeStagePlanParams::RecipientWrap(build_recipient_wrap_plan_params(
        RecipientWrapPlanParamsOverrides::default(),
    ));
    let regressions = vec![
        build_envelope_consumer_regression_case(EnvelopeConsumerRegressionCaseOverrides::default()),
        build_envelope_consumer_regression_case(EnvelopeConsumerRegressionCaseOverrides {
            check: Some(EnvelopeConsumerContractCheck::UnselectedIdentifierRefused),
            sample: Some(EnvelopeConsumerRegressionSample::UnselectedMember {
                unselected_identifier: EnvelopeIdentifier::MlweCat3,
                plan_params: wrap_plan,
                idempotency_key,
                invocation: EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::Wrap(
                    Box::new(EnvelopeWrapInput::RecipientDelivery(
                        build_recipient_wrap_input(RecipientWrapInputOverrides::default()),
                    )),
                ))),
            }),
        }),
        build_envelope_consumer_regression_case(EnvelopeConsumerRegressionCaseOverrides {
            check: Some(EnvelopeConsumerContractCheck::OperationMismatchRefused),
            sample: Some(EnvelopeConsumerRegressionSample::MismatchedOperation {
                plan_params: wrap_plan,
                idempotency_key,
                input: EnvelopeCallInput::GenerateKeys(
                    EnvelopeGenerateKeysInput::RecipientDelivery(
                        build_recipient_generate_keys_input(
                            RecipientGenerateKeysInputOverrides::default(),
                        ),
                    ),
                ),
            }),
        }),
        build_envelope_consumer_regression_case(EnvelopeConsumerRegressionCaseOverrides {
            check: Some(EnvelopeConsumerContractCheck::KeyOnlyResumeRefused),
            sample: Some(EnvelopeConsumerRegressionSample::ResumeAttempt {
                plan_params: wrap_plan,
                idempotency_key,
            }),
        }),
        build_envelope_consumer_regression_case(EnvelopeConsumerRegressionCaseOverrides {
            check: Some(EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused),
            sample: Some(EnvelopeConsumerRegressionSample::UnacceptedDescriptor(
                build_envelope_unaccepted_call_case(Default::default()),
            )),
        }),
        build_envelope_consumer_regression_case(EnvelopeConsumerRegressionCaseOverrides {
            check: Some(EnvelopeConsumerContractCheck::MalformedEncodingValueRefusal),
            sample: Some(EnvelopeConsumerRegressionSample::MalformedInput(
                build_envelope_malformed_call_case(Default::default()),
            )),
        }),
    ];

    let pairwise_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });
    let pairwise_deps =
        build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlKem1024,
                TestPortFaultMode::Compliant,
            )),
            acceptance_deps: None,
        });

    let mut delayed_members = EnvelopeMemberMap::new();
    delayed_members.insert(
        EnvelopeIdentifier::MlweCat5,
        Arc::new(DelayedAcceptMalformedPort {
            inner: TestConcreteEnvelopePort::new_handle(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::Compliant,
            ),
            generate_keys_calls: AtomicUsize::new(0),
            accept_from_call_index: 45,
        }),
    );
    let delayed_deps =
        build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(EnvelopeCallDeps {
                members: delayed_members,
            }),
            acceptance_deps: None,
        });

    // Act
    let cat5_ok = runner_fn(
        &cat5_deps,
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(EnvelopeConsumerContractPayloadOverrides {
            persisted_regressions: Some(regressions),
            accepted_stage_fixtures: None,
        }),
    )
    .expect("compliant MlweCat5 consumer contract succeeds");
    let pw_ok = runner_fn(
        &pairwise_deps,
        build_envelope_consumer_contract_params(EnvelopeConsumerContractParamsOverrides {
            declaration: Some(pairwise_decl.clone()),
            generated_cases_per_slot: Some(1),
        }),
        build_envelope_consumer_contract_payload(EnvelopeConsumerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(build_complete_accepted_stage_fixtures_for_declaration(
                &pairwise_decl,
            )),
        }),
    )
    .expect("compliant MlKem1024 consumer contract succeeds");
    let mock_ok = mock_fn(
        &cat5_deps,
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );

    let pending_err = runner_fn(
        &build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::NeverResolve,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let accepted_refused_err = runner_fn(
        &build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::FailAcceptedCall,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let neg_accepted_det_err = runner_fn(
        &build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::AcceptAllNegativeCalls,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let neg_accepted_shrunk_err = runner_fn(
        &delayed_deps,
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let wrong_disp_err = runner_fn(
        &build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::PreEffectFailureOnNegativeCalls,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let dropped_coins_err = runner_fn(
        &build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::DropRecoveredWrapCoins,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let corrupted_coins_err = runner_fn(
        &build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::CorruptRecoveredWrapCoins,
            )),
            acceptance_deps: None,
        }),
        cat5_params,
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(cat5_ok.member, EnvelopeIdentifier::MlweCat5);
    assert_eq!(cat5_ok.verified_checks_count, 8);
    assert!(cat5_ok.verified_cases_count > 60);
    assert_eq!(pw_ok.member, EnvelopeIdentifier::MlKem1024);
    assert_eq!(pw_ok.verified_checks_count, 8);
    assert!(pw_ok.verified_cases_count > 30);
    assert_eq!(
        mock_ok,
        Ok(build_envelope_consumer_contract_success_return(
            EnvelopeConsumerContractSuccessReturnOverrides::default(),
        ))
    );
    assert_eq!(
        pending_err,
        Err(EnvelopeConsumerContractError::CallFutureDidNotResolve {
            check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            operation: EnvelopeOperation::GenerateKeys,
            poll_limit: MAX_CONTRACT_FUTURE_POLLS,
        })
    );

    let expected_accepted_member_err =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::GenerateKeys),
        });
    let actual_accepted_refused_err = accepted_refused_err
        .expect_err("FailAcceptedCall refuses positive stage fixture in consumer contract");
    assert_eq!(
        actual_accepted_refused_err,
        EnvelopeConsumerContractError::AcceptedInputRefused {
            check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            error: Box::new(EnvelopeError::new(
                EnvelopeInfallibleErrorParams::ValueRefusal {
                    cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
                        expected_accepted_member_err.clone(),
                    )),
                    unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
                }
            )),
        }
    );
    let EnvelopeConsumerContractError::AcceptedInputRefused {
        error: ref accepted_refused_inner,
        ..
    } = actual_accepted_refused_err
    else {
        panic!("expected AcceptedInputRefused");
    };
    assert_eq!(
        accepted_refused_inner.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_accepted_member_err)
    );

    assert_eq!(
        neg_accepted_det_err,
        Err(
            EnvelopeConsumerContractError::NegativeCaseUnexpectedlySucceeded {
                check: EnvelopeConsumerContractCheck::KeyOnlyResumeRefused,
                minimized_regression: None,
            }
        )
    );

    let mut actual_neg_shrunk_err = neg_accepted_shrunk_err
        .expect_err("DelayedAcceptMalformedPort fails seeded proptest malformed check");
    let EnvelopeConsumerContractError::NegativeCaseUnexpectedlySucceeded {
        ref mut minimized_regression,
        ..
    } = actual_neg_shrunk_err
    else {
        panic!(
            "expected NegativeCaseUnexpectedlySucceeded on shrunk proptest failure, got {actual_neg_shrunk_err:?}"
        );
    };
    let shrunk_consumer_reg = minimized_regression
        .take()
        .expect("seeded proptest failure records Some(minimized_regression)");
    assert_eq!(
        shrunk_consumer_reg.check,
        EnvelopeConsumerContractCheck::MalformedEncodingValueRefusal
    );
    let EnvelopeConsumerRegressionSample::MalformedInput(shrunk_malformed_case) =
        shrunk_consumer_reg.sample
    else {
        panic!(
            "expected MalformedInput sample in shrunk regression, got {:?}",
            shrunk_consumer_reg.sample
        );
    };
    assert_eq!(
        shrunk_malformed_case.plan_params.operation(),
        EnvelopeOperation::GenerateKeys
    );
    assert_eq!(shrunk_malformed_case.idempotency_key, idempotency_key);
    assert_eq!(
        actual_neg_shrunk_err,
        EnvelopeConsumerContractError::NegativeCaseUnexpectedlySucceeded {
            check: EnvelopeConsumerContractCheck::MalformedEncodingValueRefusal,
            minimized_regression: None,
        }
    );

    assert_eq!(
        wrong_disp_err,
        Err(
            EnvelopeConsumerContractError::UnexpectedFailureDispositionOrCause {
                check: EnvelopeConsumerContractCheck::KeyOnlyResumeRefused,
                expected_disposition: EnvelopeDisposition::ValueRefusal,
                actual_disposition: EnvelopeDisposition::PreEffectFailure,
                expected_refusal_kind: Some(EnvelopeRefusalKind::ReceiptFormRefusal),
                actual_refusal_kind: Some(EnvelopeRefusalKind::ReceiptFormRefusal),
                minimized_regression: None,
            }
        )
    );
    assert_eq!(
        dropped_coins_err,
        Err(
            EnvelopeConsumerContractError::MissingOrCorruptedRecoveredWrapCoins {
                check: EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                expected_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: None,
                minimized_regression: None,
            }
        )
    );
    assert_eq!(
        corrupted_coins_err,
        Err(
            EnvelopeConsumerContractError::MissingOrCorruptedRecoveredWrapCoins {
                check: EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                expected_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                minimized_regression: None,
            }
        )
    );
} // run_envelope_consumer_contract_verifies_compliant_members_and_detects_negative_and_recovery_violations
