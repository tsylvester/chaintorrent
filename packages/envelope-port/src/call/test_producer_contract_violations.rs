//! Unit and contract-runner tests for [`run_envelope_producer_contract`] compliant recipient and `Q17g` pairwise verification and whole-error output-conformance violation reporting (including `proptest` shrinking).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsError, EnvelopePublicKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeMemberDeclarationConstructorParamsOverrides,
    EnvelopeOperation, EnvelopeStagePlanParams, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseHpkeKemId, RecipientGenerateKeysPlanParams,
    VerifiedPopFormDescriptor, build_envelope_member_declaration,
};
use crate::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeUnconsumedSingleUseInputs, SampleEnvelopeMemberError,
    SampleEnvelopeMemberErrorOverrides, build_sample_envelope_member_error,
};
use crate::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeUnwrapCallFuture, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeWrapCallFuture, EnvelopeWrapParams, EnvelopeWrapPayload, IEnvelopePort,
};

use super::mock_contract_builders::build_complete_accepted_stage_fixtures_for_declaration;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    EnvelopeCallDeps, EnvelopeMemberMap, EnvelopeOutputConformanceFailure, EnvelopePortHandle,
    EnvelopeProducerContractCheck, EnvelopeProducerContractDepsOverrides,
    EnvelopeProducerContractError, EnvelopeProducerContractFn,
    EnvelopeProducerContractParamsOverrides, EnvelopeProducerContractPayloadOverrides,
    EnvelopeProducerContractSuccessReturnOverrides, EnvelopeProducerRegressionCaseOverrides,
    MAX_CONTRACT_FUTURE_POLLS, build_envelope_producer_contract_deps,
    build_envelope_producer_contract_params, build_envelope_producer_contract_payload,
    build_envelope_producer_contract_success_return, build_envelope_producer_regression_case,
    mock_run_envelope_producer_contract, run_envelope_producer_contract,
};

struct DelayedCorruptKeygenPort {
    compliant: EnvelopePortHandle,
    corrupt: EnvelopePortHandle,
    generate_keys_calls: AtomicUsize,
    corrupt_from_call_index: usize,
}

impl IEnvelopePort for DelayedCorruptKeygenPort {
    fn generate_keys<'a>(
        &'a self,
        params: EnvelopeGenerateKeysParams,
        payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        let idx = self.generate_keys_calls.fetch_add(1, Ordering::SeqCst);
        if idx >= self.corrupt_from_call_index {
            return self.corrupt.generate_keys(params, payload);
        }
        self.compliant.generate_keys(params, payload)
    }

    fn verify_pop<'a>(
        &'a self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        self.compliant.verify_pop(params, payload)
    }

    fn wrap<'a>(
        &'a self,
        params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        self.compliant.wrap(params, payload)
    }

    fn unwrap<'a>(
        &'a self,
        params: EnvelopeUnwrapParams,
        payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        self.compliant.unwrap(params, payload)
    }
}

/// Covers: CR-04@v3, IW-05@v3, BRANCH-PRODUCER-CONTRACT-SUCCESS, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: run_envelope_producer_contract satisfies EnvelopeProducerContractFn, verifies all 6 check phases across recipient MlweCat5 and Q17g pairwise MlKem1024 members (including persisted_regressions), and fails closed on unready futures, accepted call errors, output role mismatches, and receipt-decode/custody/witness/commit-receipt conformance violations (recording Some minimized_regression on shrunk proptest failures and None on consumed fixtures).
/// Arrange: compliant MlweCat5 and MlKem1024 ports, plus fault-injected ports for NeverResolve, FailAcceptedCall, WrongGenerateKeysRole, CorruptGeneratedPublicKeyForm, WrongVerifiedPopDescriptor, WrongWrapCommitMode, and PairwiseUnwrapHolderSeedCustodyViolation.
/// Act: run run_envelope_producer_contract and mock_run_envelope_producer_contract across compliant and defective ports, plus a proptest-shrunk GenerateKeys violation where fixtures pass and seeded proptest catches CorruptGeneratedPublicKeyForm.
/// Assert: compliant runs return exact verified_checks_count == 6 and verified_cases_count, mock function returns built default success, and defective ports equal whole expected CallFutureDidNotResolve, AcceptedCallFailed (with opaque MemberSource downcast), OutputOperationOrRoleMismatch, and EmittedOutputFailedReceiptDecode errors.
#[test]
fn run_envelope_producer_contract_verifies_compliant_members_and_fails_closed_on_violations() {
    // Arrange
    let runner_fn: EnvelopeProducerContractFn = run_envelope_producer_contract;
    let mock_fn: EnvelopeProducerContractFn = mock_run_envelope_producer_contract;

    let cat5_deps = build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
        call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        )),
        acceptance_deps: None,
    });
    let cat5_params =
        build_envelope_producer_contract_params(EnvelopeProducerContractParamsOverrides {
            declaration: None,
            generated_cases_per_plan: Some(2),
        });
    let cat5_decl = cat5_params.declaration.clone();
    let cat5_payload =
        build_envelope_producer_contract_payload(EnvelopeProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_envelope_producer_regression_case(
                EnvelopeProducerRegressionCaseOverrides::default(),
            )]),
            accepted_stage_fixtures: None,
        });

    let pairwise_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });
    let pairwise_deps =
        build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlKem1024,
                TestPortFaultMode::Compliant,
            )),
            acceptance_deps: None,
        });
    let pairwise_params =
        build_envelope_producer_contract_params(EnvelopeProducerContractParamsOverrides {
            declaration: Some(pairwise_decl.clone()),
            generated_cases_per_plan: Some(2),
        });
    let pairwise_payload =
        build_envelope_producer_contract_payload(EnvelopeProducerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(build_complete_accepted_stage_fixtures_for_declaration(
                &pairwise_decl,
            )),
        });

    // Act
    let cat5_ok = runner_fn(&cat5_deps, cat5_params.clone(), cat5_payload);
    let pw_ok = runner_fn(&pairwise_deps, pairwise_params.clone(), pairwise_payload);
    let mock_ok = mock_fn(
        &cat5_deps,
        cat5_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );

    let pending_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::NeverResolve,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let call_fail_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::FailAcceptedCall,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let role_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::WrongGenerateKeysRole,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let decode_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::CorruptGeneratedPublicKeyForm,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let pop_witness_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::WrongVerifiedPopDescriptor,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let wrap_receipt_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::WrongWrapCommitMode,
            )),
            acceptance_deps: None,
        }),
        cat5_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let mut delayed_members = EnvelopeMemberMap::new();
    delayed_members.insert(
        EnvelopeIdentifier::MlweCat5,
        Arc::new(DelayedCorruptKeygenPort {
            compliant: TestConcreteEnvelopePort::new_handle(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::Compliant,
            ),
            corrupt: TestConcreteEnvelopePort::new_handle(
                EnvelopeIdentifier::MlweCat5,
                TestPortFaultMode::CorruptGeneratedPublicKeyForm,
            ),
            generate_keys_calls: AtomicUsize::new(0),
            corrupt_from_call_index: 8,
        }),
    );
    let shrunk_decode_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(EnvelopeCallDeps {
                members: delayed_members,
            }),
            acceptance_deps: None,
        }),
        cat5_params,
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let pw_custody_err = runner_fn(
        &build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlKem1024,
                TestPortFaultMode::PairwiseUnwrapHolderSeedCustodyViolation,
            )),
            acceptance_deps: None,
        }),
        pairwise_params,
        build_envelope_producer_contract_payload(EnvelopeProducerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(build_complete_accepted_stage_fixtures_for_declaration(
                &pairwise_decl,
            )),
        }),
    );

    // Assert
    assert_eq!(
        cat5_ok,
        Ok(build_envelope_producer_contract_success_return(
            EnvelopeProducerContractSuccessReturnOverrides {
                member: Some(EnvelopeIdentifier::MlweCat5),
                verified_checks_count: Some(6),
                verified_cases_count: Some(1 + 15 + 4 * 2),
            }
        ))
    );
    assert_eq!(
        pw_ok,
        Ok(build_envelope_producer_contract_success_return(
            EnvelopeProducerContractSuccessReturnOverrides {
                member: Some(EnvelopeIdentifier::MlKem1024),
                verified_checks_count: Some(6),
                verified_cases_count: Some(10 + 2),
            }
        ))
    );
    assert_eq!(
        mock_ok,
        Ok(build_envelope_producer_contract_success_return(
            EnvelopeProducerContractSuccessReturnOverrides::default(),
        ))
    );
    assert_eq!(
        pending_err,
        Err(EnvelopeProducerContractError::CallFutureDidNotResolve {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
            operation: EnvelopeOperation::GenerateKeys,
            poll_limit: MAX_CONTRACT_FUTURE_POLLS,
        })
    );

    let expected_call_fail_member_err =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::GenerateKeys),
        });
    let actual_call_fail_err =
        call_fail_err.expect_err("FailAcceptedCall fails producer AcceptedCallFailed");
    assert_eq!(
        actual_call_fail_err,
        EnvelopeProducerContractError::AcceptedCallFailed {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
            error: Box::new(EnvelopeError::new(
                EnvelopeInfallibleErrorParams::ValueRefusal {
                    cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
                        expected_call_fail_member_err.clone(),
                    )),
                    unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
                }
            )),
        }
    );
    let EnvelopeProducerContractError::AcceptedCallFailed {
        error: ref call_fail_inner,
        ..
    } = actual_call_fail_err
    else {
        panic!("expected AcceptedCallFailed");
    };
    assert_eq!(
        call_fail_inner.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_call_fail_member_err)
    );

    assert_eq!(
        role_err,
        Err(
            EnvelopeProducerContractError::OutputOperationOrRoleMismatch {
                check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
                expected_operation: EnvelopeOperation::GenerateKeys,
                actual_operation: EnvelopeOperation::GenerateKeys,
                expected_role: EnvelopeChannelRole::RecipientDelivery,
                actual_role: EnvelopeChannelRole::PairwiseDevicePairing,
            }
        )
    );
    assert_eq!(
        decode_err,
        Err(
            EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
                check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
                minimized_regression: None,
                detail: EnvelopeOutputConformanceFailure::EnvelopeForms(
                    EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
                        expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                        actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                    }
                ),
            }
        )
    );
    assert_eq!(
        pop_witness_err,
        Err(
            EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
                check: EnvelopeProducerContractCheck::VerifyPopWitnessBinding,
                minimized_regression: None,
                detail: EnvelopeOutputConformanceFailure::VerifiedPopDescriptorDisagreement {
                    expected_form: VerifiedPopFormDescriptor::RecipientRegistration {
                        algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                        signer_commitment_form:
                            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    },
                    actual_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                        hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                        reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    },
                },
            }
        )
    );
    assert_eq!(
        wrap_receipt_err,
        Err(
            EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
                check: EnvelopeProducerContractCheck::WrapEnvelopeAndCommitReceipt,
                minimized_regression: None,
                detail: EnvelopeOutputConformanceFailure::WrapCoinsCommitReceiptMismatch {
                    expected_scope: SingleUseScope::AssetScope,
                    actual_scope: SingleUseScope::AssetScope,
                    expected_mode: SingleUseCommitMode::OutputEmission,
                    actual_mode: SingleUseCommitMode::DurableStoreCustody,
                },
            }
        )
    );

    let mut actual_shrunk_decode_err = shrunk_decode_err
        .expect_err("DelayedCorruptKeygenPort fails seeded proptest GenerateKeys run");
    let EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
        ref mut minimized_regression,
        ..
    } = actual_shrunk_decode_err
    else {
        panic!(
            "expected EmittedOutputFailedReceiptDecode on shrunk proptest failure, got {actual_shrunk_decode_err:?}"
        );
    };
    let shrunk_reg = minimized_regression
        .take()
        .expect("seeded proptest failure records Some(minimized_regression)");
    assert_eq!(
        shrunk_reg.check,
        EnvelopeProducerContractCheck::GenerateKeysReceiptDecode
    );
    assert_eq!(
        shrunk_reg.fixture.plan_params,
        EnvelopeStagePlanParams::RecipientGenerateKeys(RecipientGenerateKeysPlanParams {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            signer_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
    );
    assert_eq!(
        shrunk_reg.fixture.idempotency_key,
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    );
    assert_eq!(
        accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: cat5_decl,
                plan_params: shrunk_reg.fixture.plan_params,
            },
            EnvelopeAcceptancePayload {
                input_forms: shrunk_reg.fixture.input.input_forms(),
            },
        )
        .map(|forms| forms.operation()),
        Ok(EnvelopeOperation::GenerateKeys)
    );
    assert_eq!(
        actual_shrunk_decode_err,
        EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
            check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
            minimized_regression: None,
            detail: EnvelopeOutputConformanceFailure::EnvelopeForms(
                EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
                    expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                    actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                }
            ),
        }
    );

    assert_eq!(
        pw_custody_err,
        Err(
            EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
                check: EnvelopeProducerContractCheck::UnwrapMaterialCustody,
                minimized_regression: None,
                detail: EnvelopeOutputConformanceFailure::PairwiseSyncedSecretsMaterialOrBoundsViolation {
                    actual_material_kind: SecretMaterialKind::HolderSeed,
                    min_bytes: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                    max_bytes: MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                    actual_bytes: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                },
            }
        )
    );
} // run_envelope_producer_contract_verifies_compliant_members_and_fails_closed_on_violations
