//! Unit tests for `run_kdf_consumer_contract` missing-member, declaration-mismatch, invalid-regression, fold-mismatch, and faulty-port shrinking and violation reporting.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::acceptance::KdfCompositionRefusal;
use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfIdentifier, KdfInputSlot,
    KdfKeyInputFormDescriptor, KdfMemberDeclarationConstructorParamsOverrides,
    KdfOutputFormDescriptor, KdfPlanParamsConstructorParamsOverrides, build_kdf_member_declaration,
    build_kdf_plan_params,
};
use crate::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectMemberErrorParamsOverrides, KdfUnconsumedInputs, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_pre_effect_member_error_params,
    build_synthetic_kdf_member_error,
};
use crate::port::{
    BoundedPublicTranscriptContextOverrides, IKdfPort, KdfContextInput, KdfOutput, KdfPayload,
    KdfPortParams, KdfPortReturn, build_bounded_public_transcript_context,
};

use super::mock_samples::reconstruct_consumer_payload;
use super::test::ReferenceTestKdfPort;
use super::{
    KdfCallDepsOverrides, KdfConsumerContractCheck, KdfConsumerContractDepsOverrides,
    KdfConsumerContractParamsOverrides, KdfConsumerContractPayloadOverrides, KdfContractCheck,
    KdfContractEnvelopeSample, KdfContractFreshSampleOverrides,
    KdfContractInvocationSampleOverrides, KdfContractKeySample, KdfContractRegressionCaseOverrides,
    KdfContractRunnerError, KdfPortHandle, KdfPublicSingleUseKeySampleOverrides,
    KdfSecretKeySampleOverrides, build_kdf_call_deps, build_kdf_consumer_contract_deps,
    build_kdf_consumer_contract_params, build_kdf_consumer_contract_payload,
    build_kdf_contract_fresh_sample, build_kdf_contract_invocation_sample,
    build_kdf_contract_regression_case, build_kdf_public_single_use_key_sample,
    build_kdf_secret_key_sample, run_kdf_consumer_contract,
};

enum ConsumerFaultMode {
    RefuseAccepted,
    AcceptEverything,
    WrongDispositionPreEffectFailure,
    DropSingleUseOnRefusal,
}

struct FaultyConsumerPort {
    mode: ConsumerFaultMode,
}

impl IKdfPort for FaultyConsumerPort {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let stage_key = *payload.stage_key();
        match self.mode {
            ConsumerFaultMode::RefuseAccepted => Err(KdfError::pre_effect_member_source(
                KdfPreEffectMemberErrorParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: KdfIdentifier::Kmac256,
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    source: Box::new(build_synthetic_kdf_member_error(
                        SyntheticKdfMemberErrorOverrides {
                            member: Some(KdfIdentifier::Kmac256),
                            detail_code: Some(6_101_u16),
                        },
                    )),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                },
            )),
            ConsumerFaultMode::AcceptEverything => Ok(KdfOutput::MultiUseSecret(
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                        declared_byte_length: KDF_OUTPUT_512_BYTES,
                    }),
                    secret_bytes: None,
                }),
            )),
            ConsumerFaultMode::WrongDispositionPreEffectFailure => Err(
                KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
                    disposition: KdfPreEffectDisposition::PreEffectFailure,
                    member: KdfIdentifier::Kmac256,
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    source: Box::new(build_synthetic_kdf_member_error(
                        SyntheticKdfMemberErrorOverrides {
                            member: Some(KdfIdentifier::Kmac256),
                            detail_code: Some(6_102_u16),
                        },
                    )),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            ),
            ConsumerFaultMode::DropSingleUseOnRefusal => {
                drop(payload);
                Err(KdfError::pre_effect_member_source(
                    KdfPreEffectMemberErrorParams {
                        disposition: KdfPreEffectDisposition::ValueRefusal,
                        member: KdfIdentifier::Kmac256,
                        domain_profile: Some(params.domain_profile()),
                        stage_key: Some(stage_key),
                        source: Box::new(build_synthetic_kdf_member_error(
                            SyntheticKdfMemberErrorOverrides {
                                member: Some(KdfIdentifier::Kmac256),
                                detail_code: Some(6_103_u16),
                            },
                        )),
                        unconsumed_inputs: KdfUnconsumedInputs::empty(),
                    },
                ))
            }
        }
    }
}

/// Covers: CR-05@v3, CR-11@v3, BRANCH-CONSUMER-CONTRACT-MISSING-MEMBER-OR-VIOLATION-REPORTED
/// Contract: run_kdf_consumer_contract fails closed on missing/mismatched member wiring, unconstructible persisted regressions, and acceptance fold mismatches, and shrinks/reports UnexpectedCallRefusal, UnacceptedOrMalformedInputSucceeded, WrongRefusalDisposition, and SingleUseInputRecoveryMismatch with intact callee KdfError sources.
/// Arrange: empty/mismatched deps, 0-byte PublicSingleUse unconstructible regression, accepted-labeled DecryptedCredential fold-mismatch regression, and four FaultyConsumerPort implementations.
/// Act: invoke run_kdf_consumer_contract across each wiring, regression, and faulty-port failure condition.
/// Assert: each invocation matches the whole expected KdfContractRunnerError variant and surfaces intact KdfCompositionRefusal or KdfError (with SyntheticKdfMemberError) via Error::source().
#[test]
fn consumer_contract_fails_closed_on_wiring_invalid_regression_fold_mismatch_and_faulty_port_violations()
 {
    // Arrange
    let empty_deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(BTreeMap::new(), KdfCallDepsOverrides),
        KdfConsumerContractDepsOverrides,
    );
    let ref_port: KdfPortHandle = Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Kmac256));
    let ref_deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(
            BTreeMap::from([(KdfIdentifier::Kmac256, ref_port)]),
            KdfCallDepsOverrides,
        ),
        KdfConsumerContractDepsOverrides,
    );
    let refuse_accepted_port: KdfPortHandle = Arc::new(FaultyConsumerPort {
        mode: ConsumerFaultMode::RefuseAccepted,
    });
    let refuse_accepted_deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(
            BTreeMap::from([(KdfIdentifier::Kmac256, refuse_accepted_port)]),
            KdfCallDepsOverrides,
        ),
        KdfConsumerContractDepsOverrides,
    );
    let accept_all_port: KdfPortHandle = Arc::new(FaultyConsumerPort {
        mode: ConsumerFaultMode::AcceptEverything,
    });
    let accept_all_deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(
            BTreeMap::from([(KdfIdentifier::Kmac256, accept_all_port)]),
            KdfCallDepsOverrides,
        ),
        KdfConsumerContractDepsOverrides,
    );
    let wrong_disp_port: KdfPortHandle = Arc::new(FaultyConsumerPort {
        mode: ConsumerFaultMode::WrongDispositionPreEffectFailure,
    });
    let wrong_disp_deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(
            BTreeMap::from([(KdfIdentifier::Kmac256, wrong_disp_port)]),
            KdfCallDepsOverrides,
        ),
        KdfConsumerContractDepsOverrides,
    );
    let drop_su_port: KdfPortHandle = Arc::new(FaultyConsumerPort {
        mode: ConsumerFaultMode::DropSingleUseOnRefusal,
    });
    let drop_su_deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(
            BTreeMap::from([(KdfIdentifier::Kmac256, drop_su_port)]),
            KdfCallDepsOverrides,
        ),
        KdfConsumerContractDepsOverrides,
    );
    let blake3_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..KdfMemberDeclarationConstructorParamsOverrides::default()
        });
    let zero_cases_params =
        build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides {
            proptest_cases_per_check: Some(0),
            ..KdfConsumerContractParamsOverrides::default()
        });

    let invalid_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some("empty_public_su".to_owned()),
        sample: Some(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides {
                envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                    build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                        primary_key: Some(KdfContractKeySample::PublicSingleUse(
                            build_kdf_public_single_use_key_sample(
                                KdfPublicSingleUseKeySampleOverrides {
                                    material_kind: None,
                                    public_bytes: Some(Vec::new()),
                                },
                            ),
                        )),
                        secondary_key: None,
                        derivation_context: None,
                    }),
                ))),
                ..KdfContractInvocationSampleOverrides::default()
            },
        )),
    });
    let fold_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some(format!(
            "{}:bad_fold",
            KdfConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed.name()
        )),
        sample: Some(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides {
                envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                    build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                        primary_key: Some(KdfContractKeySample::SecretMaterial(
                            build_kdf_secret_key_sample(KdfSecretKeySampleOverrides {
                                form_descriptor: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                                    secret_form: SecretFormDescriptor::DecryptedCredential {
                                        declared_byte_length: KDF_OUTPUT_256_BYTES,
                                    },
                                }),
                                parameter_set_digest: None,
                                key_material: None,
                            }),
                        )),
                        secondary_key: None,
                        derivation_context: None,
                    }),
                ))),
                ..KdfContractInvocationSampleOverrides::default()
            },
        )),
    });
    let expected_fold_refusal = KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
        slot: KdfInputSlot::PrimaryKey,
    };
    let expected_det_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let expected_resume_reg =
        build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
            case_label: Some(
                "unaccepted_descriptor_and_envelope_variants_refused:deterministic".to_owned(),
            ),
            sample: Some(build_kdf_contract_invocation_sample(
                KdfContractInvocationSampleOverrides {
                    plan_params: Some(expected_det_plan.clone()),
                    stage_key: None,
                    envelope: Some(KdfContractEnvelopeSample::ResumeByKey),
                },
            )),
        });
    let expected_6101 = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(6_101_u16),
    });
    let expected_6102 = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(6_102_u16),
    });
    let expected_wrong_disp_call_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::PreEffectFailure),
            source: Some(Box::new(expected_6102.clone())),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfPreEffectMemberErrorParamsOverrides::default()
        }),
    );
    let valid_32_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let expected_su_key_sample = KdfContractKeySample::SecretMaterial(build_kdf_secret_key_sample(
        KdfSecretKeySampleOverrides {
            form_descriptor: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: valid_32_form,
                },
            }),
            parameter_set_digest: Some(None),
            key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(valid_32_form),
                    secret_bytes: None,
                },
            )),
        },
    ));
    let expected_two_su_reg =
        build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
            case_label: Some(
                "unaccepted_descriptor_and_envelope_variants_refused:deterministic".to_owned(),
            ),
            sample: Some(build_kdf_contract_invocation_sample(
                KdfContractInvocationSampleOverrides {
                    plan_params: Some(expected_det_plan),
                    stage_key: None,
                    envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                        build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                            primary_key: Some(expected_su_key_sample.clone()),
                            secondary_key: Some(Some(expected_su_key_sample)),
                            derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                                build_bounded_public_transcript_context(
                                    BoundedPublicTranscriptContextOverrides {
                                        transcript_bytes: Some(b"public-transcript".to_vec()),
                                    },
                                ),
                            )),
                        }),
                    ))),
                },
            )),
        });

    let deterministic_cases = [
        (
            "missing_member",
            &empty_deps,
            zero_cases_params.clone(),
            build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default()),
            KdfContractRunnerError::MissingTargetMemberInDeps {
                expected_member: KdfIdentifier::Kmac256,
            },
        ),
        (
            "declaration_mismatch",
            &ref_deps,
            build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides {
                member: Some(KdfIdentifier::Kmac256),
                declaration: Some(blake3_decl),
                proptest_cases_per_check: Some(0),
                deterministic_seed: None,
            }),
            build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default()),
            KdfContractRunnerError::DeclarationMemberMismatch {
                expected_member: KdfIdentifier::Kmac256,
                declared_member: KdfIdentifier::Blake3Keyed,
            },
        ),
        (
            "invalid_regression",
            &ref_deps,
            zero_cases_params.clone(),
            build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides {
                persisted_regressions: Some(vec![invalid_reg.clone()]),
            }),
            KdfContractRunnerError::InvalidRegressionSample {
                minimized_regression: Box::new(invalid_reg),
            },
        ),
        (
            "fold_mismatch",
            &ref_deps,
            zero_cases_params.clone(),
            build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides {
                persisted_regressions: Some(vec![fold_reg]),
            }),
            KdfContractRunnerError::AcceptanceFoldMismatch {
                refusal: expected_fold_refusal.clone(),
            },
        ),
        (
            "accept_everything",
            &accept_all_deps,
            zero_cases_params.clone(),
            build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default()),
            KdfContractRunnerError::UnacceptedOrMalformedInputSucceeded {
                check: KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
                unexpected_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                        declared_byte_length: KDF_OUTPUT_512_BYTES,
                    },
                },
                minimized_regression: Box::new(expected_resume_reg.clone()),
            },
        ),
        (
            "wrong_disposition",
            &wrong_disp_deps,
            zero_cases_params.clone(),
            build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default()),
            KdfContractRunnerError::WrongRefusalDisposition {
                check: KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
                call_error: Box::new(expected_wrong_disp_call_err),
                minimized_regression: Box::new(expected_resume_reg),
            },
        ),
        (
            "drop_single_use",
            &drop_su_deps,
            zero_cases_params,
            build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default()),
            KdfContractRunnerError::SingleUseInputRecoveryMismatch {
                check: KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
                expected_count: 2_usize,
                recovered_count: 0_usize,
                minimized_regression: Box::new(expected_two_su_reg),
            },
        ),
    ];

    // Act
    let mut deterministic_outcomes = Vec::with_capacity(deterministic_cases.len());
    for (case_name, case_deps, case_params, case_payload, expected_err) in deterministic_cases {
        let outcome = run_kdf_consumer_contract(case_deps, case_params, case_payload);
        deterministic_outcomes.push((case_name, outcome, expected_err));
    }
    let refuse_accepted_res = run_kdf_consumer_contract(
        &refuse_accepted_deps,
        build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides {
            proptest_cases_per_check: Some(2),
            ..KdfConsumerContractParamsOverrides::default()
        }),
        build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default()),
    );

    // Assert
    for (case_name, outcome, expected_err) in deterministic_outcomes {
        if case_name == "fold_mismatch"
            && let Err(ref err) = outcome
        {
            assert_eq!(
                err.source()
                    .and_then(|src| src.downcast_ref::<KdfCompositionRefusal>()),
                Some(&expected_fold_refusal),
                "{case_name}"
            );
        }
        if case_name == "wrong_disposition"
            && let Err(ref err) = outcome
        {
            let kdf_src = err.source().and_then(|src| src.downcast_ref::<KdfError>());
            assert!(kdf_src.is_some(), "{case_name}");
            if let Some(inner) = kdf_src {
                assert_eq!(
                    inner.downcast_member_source::<SyntheticKdfMemberError>(),
                    Some(&expected_6102),
                    "{case_name}"
                );
            }
        }
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    assert!(refuse_accepted_res.is_err());
    if let Err(err) = refuse_accepted_res {
        let kdf_src = err.source().and_then(|src| src.downcast_ref::<KdfError>());
        assert!(kdf_src.is_some());
        if let Some(inner) = kdf_src {
            assert_eq!(
                inner.downcast_member_source::<SyntheticKdfMemberError>(),
                Some(&expected_6101)
            );
        }
        let minimized = match &err {
            KdfContractRunnerError::UnexpectedCallRefusal {
                minimized_regression,
                ..
            } => (**minimized_regression).clone(),
            KdfContractRunnerError::MissingTargetMemberInDeps { .. }
            | KdfContractRunnerError::DeclarationMemberMismatch { .. }
            | KdfContractRunnerError::InvalidRegressionSample { .. }
            | KdfContractRunnerError::AcceptanceFoldMismatch { .. }
            | KdfContractRunnerError::SampleCounterOverflow
            | KdfContractRunnerError::OutputFormOrWidthMismatch { .. }
            | KdfContractRunnerError::OutputConformanceFailure { .. }
            | KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody { .. }
            | KdfContractRunnerError::BoundProvenanceInheritanceMismatch { .. }
            | KdfContractRunnerError::NonDeterministicReplayOutput { .. }
            | KdfContractRunnerError::UnseparatedCustomizationOutput { .. }
            | KdfContractRunnerError::UnacceptedOrMalformedInputSucceeded { .. }
            | KdfContractRunnerError::WrongRefusalDisposition { .. }
            | KdfContractRunnerError::SingleUseInputRecoveryMismatch { .. } => {
                build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides::default())
            }
        };
        assert_eq!(
            minimized.case_label,
            "accepted_forms_and_related_tuples_succeed:proptest"
        );
        let reconstructed_payload = reconstruct_consumer_payload(&minimized.sample);
        assert!(reconstructed_payload.is_some());
        let expected_unconsumed = reconstructed_payload
            .map(KdfPayload::into_unconsumed_inputs)
            .unwrap_or_else(KdfUnconsumedInputs::empty);
        let expected_call_err = KdfError::pre_effect_member_source(
            build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
                domain_profile: Some(Some(minimized.sample.plan_params.domain_profile())),
                stage_key: Some(Some(minimized.sample.stage_key)),
                source: Some(Box::new(expected_6101)),
                unconsumed_inputs: Some(expected_unconsumed),
                ..KdfPreEffectMemberErrorParamsOverrides::default()
            }),
        );
        assert_eq!(
            err,
            KdfContractRunnerError::UnexpectedCallRefusal {
                check: KdfContractCheck::Consumer(
                    KdfConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed
                ),
                call_error: Box::new(expected_call_err),
                minimized_regression: Box::new(minimized),
            }
        );
    }
} // consumer_contract_fails_closed_on_wiring_invalid_regression_fold_mismatch_and_faulty_port_violations
