//! Unit tests for closed contract-check identifiers, metadata-only `KdfPublicSingleUseKeySample` `Debug`, `KdfOutputConformanceSource` / `KdfContractRunnerError` `Display` and `Error::source`, and standalone runner mocks.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitErrorOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_single_use_commit_error, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, PieceGroupKeyFormDescriptor,
    SingleUseEncapsulatedKeyCommitErrorOverrides, SingleUsePieceGroupKeyCommitErrorOverrides,
    build_single_use_encapsulated_key_commit_error, build_single_use_piece_group_key_commit_error,
};

use crate::acceptance::KdfCompositionRefusal;
use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfIdentifier, KdfInheritedSlotProperty,
    KdfInputSlot, KdfOutputFormDescriptor,
};
use crate::error::{
    KdfDisposition, KdfErrorCause, KdfErrorConstructorParamsOverrides, KdfRefusalDetail,
    KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput, SyntheticKdfMemberErrorOverrides,
    build_kdf_error, build_kdf_unconsumed_inputs, build_synthetic_kdf_member_error,
};

use super::{
    KdfCallDepsOverrides, KdfConsumerContractCheck, KdfConsumerContractDepsOverrides,
    KdfConsumerContractParamsOverrides, KdfConsumerContractPayloadOverrides,
    KdfConsumerContractSuccessReturnOverrides, KdfContractCheck, KdfContractEnvelopeSample,
    KdfContractFreshSampleOverrides, KdfContractInvocationSampleOverrides, KdfContractKeySample,
    KdfContractRegressionCaseOverrides, KdfContractRunnerError, KdfOutputConformanceSource,
    KdfProducerContractCheck, KdfProducerContractDepsOverrides, KdfProducerContractParamsOverrides,
    KdfProducerContractPayloadOverrides, KdfProducerContractSuccessReturnOverrides,
    KdfPublicSingleUseKeySampleOverrides, KdfSecretKeySampleOverrides, build_kdf_call_deps,
    build_kdf_consumer_contract_deps, build_kdf_consumer_contract_params,
    build_kdf_consumer_contract_payload, build_kdf_consumer_contract_success_return,
    build_kdf_contract_fresh_sample, build_kdf_contract_invocation_sample,
    build_kdf_contract_regression_case, build_kdf_producer_contract_deps,
    build_kdf_producer_contract_params, build_kdf_producer_contract_payload,
    build_kdf_producer_contract_success_return, build_kdf_public_single_use_key_sample,
    build_kdf_secret_key_sample, mock_run_kdf_consumer_contract, mock_run_kdf_producer_contract,
};

/// Covers: CR-05@v3, CR-11@v3, BRANCH-CONTRACT-CHECK-IDENTIFIERS-AND-ERROR-DISPLAY
/// Contract: closed contract-check enums ascend strictly with distinct snake-case spellings, KdfPublicSingleUseKeySample Debug omits raw payload bytes, and KdfOutputConformanceSource / KdfContractRunnerError format secret-free Display text and preserve intact Error::source references.
/// Arrange: ALL slices of KdfProducerContractCheck, KdfConsumerContractCheck, and KdfContractCheck, a KdfPublicSingleUseKeySample holding sentinel ASCII bytes, all 6 KdfOutputConformanceSource variants, all 15 KdfContractRunnerError variants, and mock contract runners.
/// Act: evaluate name(), BTreeSet ordering, Debug, Display, Error::source(), mock_run_kdf_producer_contract, and mock_run_kdf_consumer_contract.
/// Assert: ALL arrays match reversed-insertion BTreeSet ordering with 8 distinct names, Debug omits "PUBLIC_SENTINEL", Display formats secret-free diagnostics, Error::source() returns Some on callee-carrying variants and None on direct runner variants, and standalone runner mocks return built defaults.
#[test]
fn contract_check_identifiers_ascend_strictly_and_runner_errors_format_secret_free_with_intact_sources()
 {
    // Arrange
    let public_sample =
        build_kdf_public_single_use_key_sample(KdfPublicSingleUseKeySampleOverrides {
            material_kind: Some(PublicSingleUseMaterialKind::SignedIntent),
            public_bytes: Some(b"PUBLIC_SENTINEL_BYTES_32_LENGTH!".to_vec()),
        });
    let sample_seed_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_512_BYTES,
    };
    let regression = Box::new(build_kdf_contract_regression_case(
        KdfContractRegressionCaseOverrides {
            case_label: Some("display_check_case".to_owned()),
            sample: Some(build_kdf_contract_invocation_sample(
                KdfContractInvocationSampleOverrides {
                    envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                        build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                            primary_key: Some(KdfContractKeySample::SecretMaterial(
                                build_kdf_secret_key_sample(KdfSecretKeySampleOverrides {
                                    key_material: Some(build_secret_wrapper(
                                        SecretWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(sample_seed_form),
                                            secret_bytes: Some(
                                                b"RUNNER_SAMPLE_SECRET_SENTINEL_64B_NEVER_APPEAR_IN_ERROR_DISPLAY!"
                                                    .to_vec(),
                                            ),
                                        },
                                    )),
                                    ..KdfSecretKeySampleOverrides::default()
                                }),
                            )),
                            secondary_key: None,
                            derivation_context: None,
                        }),
                    ))),
                    ..KdfContractInvocationSampleOverrides::default()
                },
            )),
        },
    ));
    let out_form = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };
    let alt_out_form = KdfOutputFormDescriptor::MultiUsePieceGroupKey {
        piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
    };
    let synthetic_member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(9_009_u16),
    });
    let su_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let live_kdf_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        cause: Some(KdfErrorCause::OpaqueMemberSource(Box::new(
            synthetic_member_err,
        ))),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: su_secret_form,
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(su_secret_form),
                            secret_bytes: Some(b"RUNNER_UNCONSUMED_SENTINEL_32BY!".to_vec()),
                        },
                    ))),
                }),
            ))),
            secondary_key: None,
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let refusal_kdf_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::LiveLeaseConflict,
        )),
        ..KdfErrorConstructorParamsOverrides::default()
    });

    // Act
    let prod_ordered: Vec<KdfProducerContractCheck> = KdfProducerContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cons_ordered: Vec<KdfConsumerContractCheck> = KdfConsumerContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let combined_ordered: Vec<KdfContractCheck> = KdfContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let distinct_names: BTreeSet<&'static str> = KdfContractCheck::ALL
        .into_iter()
        .map(KdfContractCheck::name)
        .collect();
    let public_debug = format!("{public_sample:?}");

    let conformance_sources = [
        KdfOutputConformanceSource::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        KdfOutputConformanceSource::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            },
        ),
        KdfOutputConformanceSource::SingleUseCommit(Box::new(build_single_use_commit_error(
            SingleUseCommitErrorOverrides::default(),
        ))),
        KdfOutputConformanceSource::CapsuleAndKeyForms(
            CapsuleAndKeyFormsError::EmptyProductEncoding,
        ),
        KdfOutputConformanceSource::PieceGroupKeyCommit(Box::new(
            build_single_use_piece_group_key_commit_error(
                SingleUsePieceGroupKeyCommitErrorOverrides::default(),
            ),
        )),
        KdfOutputConformanceSource::EncapsulatedKeyCommit(Box::new(
            build_single_use_encapsulated_key_commit_error(
                SingleUseEncapsulatedKeyCommitErrorOverrides::default(),
            ),
        )),
    ];

    let direct_runner_errors = [
        KdfContractRunnerError::MissingTargetMemberInDeps {
            expected_member: KdfIdentifier::Kmac256,
        },
        KdfContractRunnerError::DeclarationMemberMismatch {
            expected_member: KdfIdentifier::Kmac256,
            declared_member: KdfIdentifier::Blake3Keyed,
        },
        KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::SampleCounterOverflow,
        KdfContractRunnerError::OutputFormOrWidthMismatch {
            check: KdfProducerContractCheck::AcceptedFormsEmitTargetDescriptor,
            expected_form: out_form,
            actual_form: alt_out_form,
            expected_bytes: 32,
            actual_bytes: 32,
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody {
            check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
            output_form: out_form,
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
            check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
            inherited_property: KdfInheritedSlotProperty::ParameterSetDigestBinding,
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::NonDeterministicReplayOutput {
            check: KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
            output_form: out_form,
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::UnseparatedCustomizationOutput {
            check: KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
            output_form: out_form,
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::UnacceptedOrMalformedInputSucceeded {
            check: KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
            unexpected_output_form: out_form,
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::SingleUseInputRecoveryMismatch {
            check: KdfConsumerContractCheck::MalformedEncodingValueRefusalAndSingleUseRecovery,
            expected_count: 2,
            recovered_count: 1,
            minimized_regression: regression.clone(),
        },
    ];

    let sourced_runner_errors = [
        KdfContractRunnerError::AcceptanceFoldMismatch {
            refusal: KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
                slot: KdfInputSlot::PrimaryKey,
            },
        },
        KdfContractRunnerError::UnexpectedCallRefusal {
            check: KdfContractCheck::Producer(
                KdfProducerContractCheck::AcceptedFormsEmitTargetDescriptor,
            ),
            call_error: Box::new(refusal_kdf_err),
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::OutputConformanceFailure {
            check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
            source: KdfOutputConformanceSource::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            minimized_regression: regression.clone(),
        },
        KdfContractRunnerError::WrongRefusalDisposition {
            check: KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
            call_error: Box::new(live_kdf_err),
            minimized_regression: regression,
        },
    ];

    let empty_deps = build_kdf_call_deps(BTreeMap::new(), KdfCallDepsOverrides);
    let mock_prod_res = mock_run_kdf_producer_contract(
        &build_kdf_producer_contract_deps(empty_deps.clone(), KdfProducerContractDepsOverrides),
        build_kdf_producer_contract_params(KdfProducerContractParamsOverrides::default()),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides::default()),
    );
    let mock_cons_res = mock_run_kdf_consumer_contract(
        &build_kdf_consumer_contract_deps(empty_deps, KdfConsumerContractDepsOverrides),
        build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides::default()),
        build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default()),
    );

    // Assert
    assert_eq!(prod_ordered, KdfProducerContractCheck::ALL);
    assert_eq!(cons_ordered, KdfConsumerContractCheck::ALL);
    assert_eq!(combined_ordered, KdfContractCheck::ALL);
    assert_eq!(distinct_names.len(), 8_usize);
    assert!(public_debug.contains("signed_intent"));
    assert!(public_debug.contains("byte_length: 32"));
    assert!(!public_debug.contains("PUBLIC_SENTINEL"));

    for src in &conformance_sources {
        let rendered = src.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("RUNNER_SAMPLE_SECRET_SENTINEL"));
        assert!(!rendered.contains("RUNNER_UNCONSUMED_SENTINEL"));
        assert!(src.source().is_some());
    }
    for err in &direct_runner_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("RUNNER_SAMPLE_SECRET_SENTINEL"));
        assert!(!rendered.contains("RUNNER_UNCONSUMED_SENTINEL"));
        assert!(err.source().is_none());
    }
    for err in &sourced_runner_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("RUNNER_SAMPLE_SECRET_SENTINEL"));
        assert!(!rendered.contains("RUNNER_UNCONSUMED_SENTINEL"));
        assert!(err.source().is_some());
    }
    assert_eq!(
        mock_prod_res,
        Ok(build_kdf_producer_contract_success_return(
            KdfProducerContractSuccessReturnOverrides::default()
        ))
    );
    assert_eq!(
        mock_cons_res,
        Ok(build_kdf_consumer_contract_success_return(
            KdfConsumerContractSuccessReturnOverrides::default()
        ))
    );
} // contract_check_identifiers_ascend_strictly_and_runner_errors_format_secret_free_with_intact_sources
