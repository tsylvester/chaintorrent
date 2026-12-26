//! Unit tests for `run_kdf_producer_contract` pre-flight wiring/regression/fold/overflow refusals and conforming `Kmac256` / `Blake3Keyed` verification.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::acceptance::KdfCompositionRefusal;
use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfIdentifier, KdfInputSlot,
    KdfKeyInputFormDescriptor, KdfMemberDeclarationConstructorParamsOverrides,
    build_kdf_member_declaration,
};

use super::mock_samples::checked_increment_counter;
use super::test::ReferenceTestKdfPort;
use super::{
    KdfCallDepsOverrides, KdfContractEnvelopeSample, KdfContractFreshSampleOverrides,
    KdfContractInvocationSampleOverrides, KdfContractKeySample, KdfContractRegressionCaseOverrides,
    KdfContractRunnerError, KdfMemberMap, KdfProducerContractDepsOverrides,
    KdfProducerContractParamsOverrides, KdfProducerContractPayloadOverrides,
    KdfProducerContractSuccessReturn, KdfSecretKeySampleOverrides,
    KdfSeededMalformedKeySampleOverrides, build_kdf_call_deps, build_kdf_contract_fresh_sample,
    build_kdf_contract_invocation_sample, build_kdf_contract_regression_case,
    build_kdf_producer_contract_deps, build_kdf_producer_contract_params,
    build_kdf_producer_contract_payload, build_kdf_secret_key_sample,
    build_kdf_seeded_malformed_key_sample, run_kdf_producer_contract,
};

/// Covers: CR-05@v3, CR-11@v3, BRANCH-PRODUCER-CONTRACT-MISSING-MEMBER-OR-ACCEPTANCE-MISMATCH
/// Contract: run_kdf_producer_contract fails closed before output counting on missing target member, declaration member mismatch, non-Fresh/malformed-key/unconstructible persisted regressions, accept_kdf fold mismatches, and checked counter overflow.
/// Arrange: empty and Kmac256-wired KdfProducerContractDeps, mismatched Blake3Keyed declaration, ResumeByKey/SeededMalformed/unconstructible regression cases, a DecryptedCredential regression case violating accept_kdf, and usize::MAX counter state.
/// Act: invoke run_kdf_producer_contract across each pre-flight condition and checked_increment_counter(usize::MAX, 1).
/// Assert: each call matches the whole expected KdfContractRunnerError variant, and AcceptanceFoldMismatch surfaces the intact KdfCompositionRefusal via Error::source().
#[test]
fn producer_contract_fails_closed_on_missing_member_declaration_mismatch_invalid_regression_fold_refusal_and_overflow()
 {
    // Arrange
    let empty_deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(BTreeMap::new(), KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let mut members: KdfMemberMap = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Kmac256)),
    );
    let wired_deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let base_params = build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
        proptest_cases_per_profile: Some(0),
        ..KdfProducerContractParamsOverrides::default()
    });
    let mismatched_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..KdfMemberDeclarationConstructorParamsOverrides::default()
        });
    let resume_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some("resume_reg".to_owned()),
        sample: Some(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides {
                envelope: Some(KdfContractEnvelopeSample::ResumeByKey),
                ..KdfContractInvocationSampleOverrides::default()
            },
        )),
    });
    let malformed_key_reg =
        build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
            case_label: Some("malformed_key_reg".to_owned()),
            sample: Some(build_kdf_contract_invocation_sample(
                KdfContractInvocationSampleOverrides {
                    envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                        build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                            primary_key: Some(
                                KdfContractKeySample::SeededMalformedEncapsulatedKey(
                                    build_kdf_seeded_malformed_key_sample(
                                        KdfSeededMalformedKeySampleOverrides::default(),
                                    ),
                                ),
                            ),
                            secondary_key: None,
                            derivation_context: None,
                        }),
                    ))),
                    ..KdfContractInvocationSampleOverrides::default()
                },
            )),
        });
    let unconstructible_reg =
        build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
            case_label: Some("unconstructible_reg".to_owned()),
            sample: Some(build_kdf_contract_invocation_sample(
                KdfContractInvocationSampleOverrides {
                    envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                        build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                            primary_key: Some(KdfContractKeySample::SecretMaterial(
                                build_kdf_secret_key_sample(KdfSecretKeySampleOverrides {
                                    form_descriptor: Some(
                                        KdfKeyInputFormDescriptor::MultiUseSecret {
                                            secret_form: SecretFormDescriptor::WrappingKey {
                                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                                            },
                                        },
                                    ),
                                    parameter_set_digest: None,
                                    key_material: Some(build_secret_wrapper(
                                        SecretWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                SecretFormDescriptor::PublisherDerivationSeed {
                                                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                                                },
                                            ),
                                            secret_bytes: None,
                                        },
                                    )),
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
    let fold_mismatch_reg =
        build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
            case_label: Some("fold_mismatch_reg".to_owned()),
            sample: Some(build_kdf_contract_invocation_sample(
                KdfContractInvocationSampleOverrides {
                    envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                        build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                            primary_key: Some(KdfContractKeySample::SecretMaterial(
                                build_kdf_secret_key_sample(KdfSecretKeySampleOverrides {
                                    form_descriptor: Some(
                                        KdfKeyInputFormDescriptor::MultiUseSecret {
                                            secret_form:
                                                SecretFormDescriptor::DecryptedCredential {
                                                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                                                },
                                        },
                                    ),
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

    // Act
    let missing_res = run_kdf_producer_contract(
        &empty_deps,
        base_params.clone(),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides::default()),
    );
    let mismatch_res = run_kdf_producer_contract(
        &wired_deps,
        build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
            member: Some(KdfIdentifier::Kmac256),
            declaration: Some(mismatched_decl),
            proptest_cases_per_profile: Some(0),
            deterministic_seed: None,
        }),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides::default()),
    );
    let resume_res = run_kdf_producer_contract(
        &wired_deps,
        base_params.clone(),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![resume_reg.clone()]),
        }),
    );
    let malformed_key_res = run_kdf_producer_contract(
        &wired_deps,
        base_params.clone(),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![malformed_key_reg.clone()]),
        }),
    );
    let unconstructible_res = run_kdf_producer_contract(
        &wired_deps,
        base_params.clone(),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![unconstructible_reg.clone()]),
        }),
    );
    let fold_res = run_kdf_producer_contract(
        &wired_deps,
        base_params,
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![fold_mismatch_reg]),
        }),
    );
    let overflow_res = checked_increment_counter(usize::MAX, 1_usize);

    // Assert
    assert_eq!(
        missing_res,
        Err(KdfContractRunnerError::MissingTargetMemberInDeps {
            expected_member: KdfIdentifier::Kmac256,
        })
    );
    assert_eq!(
        mismatch_res,
        Err(KdfContractRunnerError::DeclarationMemberMismatch {
            expected_member: KdfIdentifier::Kmac256,
            declared_member: KdfIdentifier::Blake3Keyed,
        })
    );
    assert_eq!(
        resume_res,
        Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: Box::new(resume_reg),
        })
    );
    assert_eq!(
        malformed_key_res,
        Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: Box::new(malformed_key_reg),
        })
    );
    assert_eq!(
        unconstructible_res,
        Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: Box::new(unconstructible_reg),
        })
    );
    let expected_fold_refusal = KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
        slot: KdfInputSlot::PrimaryKey,
    };
    assert_eq!(
        fold_res,
        Err(KdfContractRunnerError::AcceptanceFoldMismatch {
            refusal: expected_fold_refusal.clone(),
        })
    );
    if let Err(err) = fold_res {
        assert_eq!(
            err.source()
                .and_then(|src| src.downcast_ref::<KdfCompositionRefusal>()),
            Some(&expected_fold_refusal)
        );
    }
    assert_eq!(
        overflow_res,
        Err(KdfContractRunnerError::SampleCounterOverflow)
    );
} // producer_contract_fails_closed_on_missing_member_declaration_mismatch_invalid_regression_fold_refusal_and_overflow

/// Covers: CR-05@v3, CR-11@v3, BRANCH-PRODUCER-CONTRACT-CONFORMANCE-AND-DETERMINISM-VERIFIED
/// Contract: run_kdf_producer_contract replays persisted regressions ahead of seeded proptest generation and verifies descriptor emission, receipt decoding, custody/commit discipline, provenance inheritance, repeatability, and domain separation across all accepted profiles of Kmac256 and Blake3Keyed.
/// Arrange: ReferenceTestKdfPort instances for Kmac256 (17 profiles) and Blake3Keyed (9 profiles) with 1 persisted regression case and 2 seeded proptest cases per profile.
/// Act: invoke run_kdf_producer_contract for Kmac256 and Blake3Keyed.
/// Assert: Kmac256 succeeds with profiles_verified=17 and samples_verified=35 (1 + 17*2), and Blake3Keyed succeeds with profiles_verified=9 and samples_verified=19 (1 + 9*2).
#[test]
fn producer_contract_verifies_conforming_kmac256_and_blake3_ports_with_persisted_regressions() {
    // Arrange
    let mut members: KdfMemberMap = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Kmac256)),
    );
    members.insert(
        KdfIdentifier::Blake3Keyed,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Blake3Keyed)),
    );
    let deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let persisted =
        build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides::default());

    // Act
    let kmac_res = run_kdf_producer_contract(
        &deps,
        build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
            member: Some(KdfIdentifier::Kmac256),
            proptest_cases_per_profile: Some(2),
            ..KdfProducerContractParamsOverrides::default()
        }),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![persisted.clone()]),
        }),
    );
    let blake3_res = run_kdf_producer_contract(
        &deps,
        build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            proptest_cases_per_profile: Some(2),
            ..KdfProducerContractParamsOverrides::default()
        }),
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![persisted]),
        }),
    );

    // Assert
    assert_eq!(
        kmac_res,
        Ok(KdfProducerContractSuccessReturn {
            member: KdfIdentifier::Kmac256,
            profiles_verified: 17_usize,
            samples_verified: 35_usize,
        })
    );
    assert_eq!(
        blake3_res,
        Ok(KdfProducerContractSuccessReturn {
            member: KdfIdentifier::Blake3Keyed,
            profiles_verified: 9_usize,
            samples_verified: 19_usize,
        })
    );
} // producer_contract_verifies_conforming_kmac256_and_blake3_ports_with_persisted_regressions
