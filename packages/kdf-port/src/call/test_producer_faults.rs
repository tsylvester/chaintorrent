//! Unit tests for `run_kdf_producer_contract` shrinking and violation reporting across faulty `IKdfPort` implementations.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    PieceGroupKeyViewOverrides, build_piece_group_key_product, build_piece_group_key_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    build_deployment_id, build_deployment_id_view,
};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfDomainProfile, KdfIdentifier,
    KdfInheritedSlotProperty, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use crate::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectMemberErrorParamsOverrides, KdfUnconsumedInputs, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_pre_effect_member_error_params,
    build_synthetic_kdf_member_error,
};
use crate::port::{
    DeploymentPieceGroupContextOverrides, IKdfPort, KdfContextInput, KdfOutput, KdfPayload,
    KdfPortParams, KdfPortReturn, build_deployment_piece_group_context,
};

use super::mock_samples::reconstruct_producer_payload;
use super::{
    KdfCallDepsOverrides, KdfContractCheck, KdfContractEnvelopeSample,
    KdfContractFreshSampleOverrides, KdfContractInvocationSampleOverrides,
    KdfContractRegressionCaseOverrides, KdfContractRunnerError, KdfMemberMap,
    KdfProducerContractCheck, KdfProducerContractDepsOverrides, KdfProducerContractParamsOverrides,
    KdfProducerContractPayloadOverrides, build_kdf_call_deps, build_kdf_contract_fresh_sample,
    build_kdf_contract_invocation_sample, build_kdf_contract_regression_case,
    build_kdf_producer_contract_deps, build_kdf_producer_contract_params,
    build_kdf_producer_contract_payload, run_kdf_producer_contract,
};

enum ProducerFaultMode {
    AlwaysRefuse,
    WrongOutputForm,
    WrongPieceGroupProvenance,
    NonDeterministicReplay,
    UnseparatedCustomization,
}

struct FaultyProducerPort {
    mode: ProducerFaultMode,
    replay_counter: AtomicU8,
}

impl IKdfPort for FaultyProducerPort {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let stage_key = *payload.stage_key();
        match self.mode {
            ProducerFaultMode::AlwaysRefuse => Err(KdfError::pre_effect_member_source(
                KdfPreEffectMemberErrorParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: KdfIdentifier::Kmac256,
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    source: Box::new(build_synthetic_kdf_member_error(
                        SyntheticKdfMemberErrorOverrides {
                            member: Some(KdfIdentifier::Kmac256),
                            detail_code: Some(5_101_u16),
                        },
                    )),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                },
            )),
            ProducerFaultMode::WrongOutputForm => {
                let wrong_form = SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                };
                Ok(KdfOutput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(wrong_form),
                        secret_bytes: None,
                    },
                )))
            }
            ProducerFaultMode::WrongPieceGroupProvenance => {
                let wrong_deployment =
                    build_deployment_id(DeploymentIdConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                            bytes: Some([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
                        })),
                    });
                let view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    deployment_id: Some(wrong_deployment),
                    ..PieceGroupKeyViewOverrides::default()
                });
                Ok(KdfOutput::MultiUsePieceGroupKey(
                    build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                        view: Some(view),
                    }),
                ))
            }
            ProducerFaultMode::NonDeterministicReplay => {
                let step = self.replay_counter.fetch_add(1_u8, Ordering::SeqCst);
                let out_len = params.output_width().byte_length();
                Ok(KdfOutput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                            declared_byte_length: out_len,
                        }),
                        secret_bytes: Some(vec![step.wrapping_add(1_u8); out_len]),
                    },
                )))
            }
            ProducerFaultMode::UnseparatedCustomization => {
                let out_len = params.output_width().byte_length();
                Ok(KdfOutput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                            declared_byte_length: out_len,
                        }),
                        secret_bytes: Some(vec![0x77_u8; out_len]),
                    },
                )))
            }
        }
    }
}

/// Covers: CR-05@v3, CR-11@v3, BRANCH-PRODUCER-CONTRACT-VIOLATION-REPORTED-WITH-REGRESSION
/// Contract: run_kdf_producer_contract shrinks and reports UnexpectedCallRefusal, OutputFormOrWidthMismatch, BoundProvenanceInheritanceMismatch, NonDeterministicReplayOutput, and UnseparatedCustomizationOutput carrying minimized secret-safe KdfContractRegressionCase fixtures and intact callee errors.
/// Arrange: five FaultyProducerPort instances targeting refusal, wrong descriptor/width, wrong piece-group provenance, non-deterministic replay, and unseparated customization.
/// Act: invoke run_kdf_producer_contract against each faulty port across persisted regressions and seeded proptest shrinking.
/// Assert: each faulty port returns the matching whole expected KdfContractRunnerError variant with non-empty minimized_regression and intact Error::source downcasting on UnexpectedCallRefusal.
#[test]
fn producer_contract_shrinks_and_reports_refusal_descriptor_provenance_and_determinism_faults() {
    // Arrange
    let mut always_refuse_members: KdfMemberMap = BTreeMap::new();
    always_refuse_members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(FaultyProducerPort {
            mode: ProducerFaultMode::AlwaysRefuse,
            replay_counter: AtomicU8::new(0_u8),
        }),
    );
    let always_refuse_deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(always_refuse_members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let mut wrong_form_members: KdfMemberMap = BTreeMap::new();
    wrong_form_members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(FaultyProducerPort {
            mode: ProducerFaultMode::WrongOutputForm,
            replay_counter: AtomicU8::new(0_u8),
        }),
    );
    let wrong_form_deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(wrong_form_members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let mut wrong_prov_members: KdfMemberMap = BTreeMap::new();
    wrong_prov_members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(FaultyProducerPort {
            mode: ProducerFaultMode::WrongPieceGroupProvenance,
            replay_counter: AtomicU8::new(0_u8),
        }),
    );
    let wrong_prov_deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(wrong_prov_members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let mut nondet_members: KdfMemberMap = BTreeMap::new();
    nondet_members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(FaultyProducerPort {
            mode: ProducerFaultMode::NonDeterministicReplay,
            replay_counter: AtomicU8::new(0_u8),
        }),
    );
    let nondet_deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(nondet_members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let mut unsep_members: KdfMemberMap = BTreeMap::new();
    unsep_members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(FaultyProducerPort {
            mode: ProducerFaultMode::UnseparatedCustomization,
            replay_counter: AtomicU8::new(0_u8),
        }),
    );
    let unsep_deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(unsep_members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let pub_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some("fault_probe_case".to_owned()),
        sample: None,
    });
    let pg_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let pg_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some("pg_provenance_case".to_owned()),
        sample: Some(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides {
                plan_params: Some(pg_plan),
                stage_key: None,
                envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                    build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                        primary_key: None,
                        secondary_key: None,
                        derivation_context: Some(KdfContextInput::DeploymentPieceGroup(
                            build_deployment_piece_group_context(
                                DeploymentPieceGroupContextOverrides::default(),
                            ),
                        )),
                    }),
                ))),
            },
        )),
    });
    let zero_seed_params = build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
        proptest_cases_per_profile: Some(0),
        ..KdfProducerContractParamsOverrides::default()
    });

    // Act
    let refusal_res = run_kdf_producer_contract(
        &always_refuse_deps,
        build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
            proptest_cases_per_profile: Some(2),
            ..KdfProducerContractParamsOverrides::default()
        }),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides::default()),
    );
    let wrong_form_res = run_kdf_producer_contract(
        &wrong_form_deps,
        zero_seed_params.clone(),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![pub_reg.clone()]),
        }),
    );
    let wrong_prov_res = run_kdf_producer_contract(
        &wrong_prov_deps,
        zero_seed_params.clone(),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![pg_reg.clone()]),
        }),
    );
    let nondet_res = run_kdf_producer_contract(
        &nondet_deps,
        zero_seed_params.clone(),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![pub_reg.clone()]),
        }),
    );
    let unsep_res = run_kdf_producer_contract(
        &unsep_deps,
        zero_seed_params,
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![pub_reg.clone()]),
        }),
    );

    // Assert
    let expected_pub_out = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: KDF_OUTPUT_512_BYTES,
        },
    };
    let expected_5101 = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(5_101_u16),
    });
    assert!(refusal_res.is_err());
    if let Err(err) = refusal_res {
        let kdf_src = err.source().and_then(|src| src.downcast_ref::<KdfError>());
        assert!(kdf_src.is_some());
        if let Some(inner_kdf) = kdf_src {
            assert_eq!(
                inner_kdf.downcast_member_source::<SyntheticKdfMemberError>(),
                Some(&expected_5101)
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
        assert_eq!(minimized.case_label, "proptest_producer_publisher_root");
        let reconstructed_payload = reconstruct_producer_payload(&minimized.sample);
        assert!(reconstructed_payload.is_some());
        let expected_unconsumed = reconstructed_payload
            .map(KdfPayload::into_unconsumed_inputs)
            .unwrap_or_else(KdfUnconsumedInputs::empty);
        let expected_call_err = KdfError::pre_effect_member_source(
            build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
                domain_profile: Some(Some(minimized.sample.plan_params.domain_profile())),
                stage_key: Some(Some(minimized.sample.stage_key)),
                source: Some(Box::new(expected_5101)),
                unconsumed_inputs: Some(expected_unconsumed),
                ..KdfPreEffectMemberErrorParamsOverrides::default()
            }),
        );
        assert_eq!(
            err,
            KdfContractRunnerError::UnexpectedCallRefusal {
                check: KdfContractCheck::Producer(
                    KdfProducerContractCheck::AcceptedFormsEmitTargetDescriptor
                ),
                call_error: Box::new(expected_call_err),
                minimized_regression: Box::new(minimized),
            }
        );
    }

    assert_eq!(
        wrong_form_res,
        Err(KdfContractRunnerError::OutputFormOrWidthMismatch {
            check: KdfProducerContractCheck::AcceptedFormsEmitTargetDescriptor,
            expected_form: expected_pub_out,
            actual_form: KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            },
            expected_bytes: KDF_OUTPUT_512_BYTES,
            actual_bytes: KDF_OUTPUT_256_BYTES,
            minimized_regression: Box::new(pub_reg.clone()),
        })
    );
    assert_eq!(
        wrong_prov_res,
        Err(KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
            check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
            inherited_property: KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity,
            minimized_regression: Box::new(pg_reg),
        })
    );
    assert_eq!(
        nondet_res,
        Err(KdfContractRunnerError::NonDeterministicReplayOutput {
            check: KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
            output_form: expected_pub_out,
            minimized_regression: Box::new(pub_reg.clone()),
        })
    );
    assert_eq!(
        unsep_res,
        Err(KdfContractRunnerError::UnseparatedCustomizationOutput {
            check: KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
            output_form: expected_pub_out,
            minimized_regression: Box::new(pub_reg),
        })
    );
} // producer_contract_shrinks_and_reports_refusal_descriptor_provenance_and_determinism_faults
