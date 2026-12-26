//! Unit tests for `run_kdf_consumer_contract` covering conforming `Kmac256` and `Blake3Keyed` verification across all four consumer checks.

use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;

use crate::declaration::KdfIdentifier;

use super::test::ReferenceTestKdfPort;
use super::{
    KdfCallDepsOverrides, KdfConsumerContractDepsOverrides, KdfConsumerContractParamsOverrides,
    KdfConsumerContractPayloadOverrides, KdfContractEnvelopeSample,
    KdfContractFreshSampleOverrides, KdfContractInvocationSampleOverrides, KdfContractKeySample,
    KdfContractRegressionCaseOverrides, KdfMemberMap, KdfPublicSingleUseKeySampleOverrides,
    KdfSeededMalformedKeySampleOverrides, build_kdf_call_deps, build_kdf_consumer_contract_deps,
    build_kdf_consumer_contract_params, build_kdf_consumer_contract_payload,
    build_kdf_contract_fresh_sample, build_kdf_contract_invocation_sample,
    build_kdf_contract_regression_case, build_kdf_public_single_use_key_sample,
    build_kdf_seeded_malformed_key_sample, run_kdf_consumer_contract,
};

/// Covers: CR-05@v3, CR-11@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-BOUNDED-AND-MALFORMED-REFUSALS-VERIFIED
/// Contract: run_kdf_consumer_contract replays persisted regressions ahead of seeded proptest generation and proves accepted tuples succeed while unaccepted variants, outside-bound widths, and malformed product encodings fail with KdfDisposition::ValueRefusal and full single-use recovery.
/// Arrange: ReferenceTestKdfPort instances for Kmac256 and Blake3Keyed with persisted accepted, unaccepted (ResumeByKey and PublicSingleUse), and malformed (SeededMalformedEncapsulatedKey) regressions plus 2 seeded proptest cases per check.
/// Act: invoke run_kdf_consumer_contract for Kmac256 and Blake3Keyed.
/// Assert: both runs succeed with member matching the requested identifier and counts reflecting persisted plus seeded verification across accepted_combinations_verified, unaccepted_variants_refused, boundary_cases_verified, and malformed_cases_refused.
#[test]
fn consumer_contract_verifies_conforming_kmac256_and_blake3_ports_across_all_four_checks() {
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
    let deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(members, KdfCallDepsOverrides),
        KdfConsumerContractDepsOverrides,
    );
    let accepted_reg =
        build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides::default());
    let resume_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some("persisted_resume".to_owned()),
        sample: Some(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides {
                envelope: Some(KdfContractEnvelopeSample::ResumeByKey),
                ..KdfContractInvocationSampleOverrides::default()
            },
        )),
    });
    let public_su_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some("persisted_public_su".to_owned()),
        sample: Some(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides {
                envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                    build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                        primary_key: Some(KdfContractKeySample::PublicSingleUse(
                            build_kdf_public_single_use_key_sample(
                                KdfPublicSingleUseKeySampleOverrides::default(),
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

    let malformed_ek_reg = build_kdf_contract_regression_case(KdfContractRegressionCaseOverrides {
        case_label: Some("persisted_malformed_ek".to_owned()),
        sample: Some(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides {
                envelope: Some(KdfContractEnvelopeSample::Fresh(Box::new(
                    build_kdf_contract_fresh_sample(KdfContractFreshSampleOverrides {
                        primary_key: Some(KdfContractKeySample::SeededMalformedEncapsulatedKey(
                            build_kdf_seeded_malformed_key_sample(
                                KdfSeededMalformedKeySampleOverrides {
                                    single_use: Some(true),
                                    accepted_form: Some(
                                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                                    ),
                                    generator_seed: None,
                                    shrink_steps: None,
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

    // Act
    let kmac_res = run_kdf_consumer_contract(
        &deps,
        build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides {
            member: Some(KdfIdentifier::Kmac256),
            proptest_cases_per_check: Some(2),
            ..KdfConsumerContractParamsOverrides::default()
        }),
        build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![
                accepted_reg.clone(),
                resume_reg.clone(),
                public_su_reg.clone(),
                malformed_ek_reg.clone(),
            ]),
        }),
    );
    let blake3_res = run_kdf_consumer_contract(
        &deps,
        build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            proptest_cases_per_check: Some(2),
            ..KdfConsumerContractParamsOverrides::default()
        }),
        build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![
                accepted_reg,
                resume_reg,
                public_su_reg,
                malformed_ek_reg,
            ]),
        }),
    );

    // Assert
    assert!(kmac_res.is_ok());
    if let Ok(summary) = kmac_res {
        assert_eq!(summary.member, KdfIdentifier::Kmac256);
        assert!(summary.accepted_combinations_verified >= 3_usize);
        assert!(summary.unaccepted_variants_refused >= 8_usize);
        assert!(summary.boundary_cases_verified >= 8_usize);
        assert!(summary.malformed_cases_refused >= 3_usize);
    }
    assert!(blake3_res.is_ok());
    if let Ok(summary) = blake3_res {
        assert_eq!(summary.member, KdfIdentifier::Blake3Keyed);
        assert!(summary.accepted_combinations_verified >= 3_usize);
        assert!(summary.unaccepted_variants_refused >= 8_usize);
        assert!(summary.boundary_cases_verified >= 8_usize);
        assert!(summary.malformed_cases_refused >= 3_usize);
    }
} // consumer_contract_verifies_conforming_kmac256_and_blake3_ports_across_all_four_checks
