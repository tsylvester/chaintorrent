//! Unit tests proving [`super::run_hashing_consumer_contract`] zero-budget refusal, regression and generated failure
//! classification, and full consumer verification across `CtMerkle` and `Blake3Bao` member declarations.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingDigestSourceInput, HashingIdentifier,
    HashingInput, HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind,
    HashingOutputOverrides, HashingSecurityTier,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputView,
    HashingStagePlanParams, build_hashing_domain_tag, build_hashing_member_declaration,
    build_hashing_output, build_hashing_single_use_input_product,
};
use crate::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberErrorOverrides, build_hashing_synthetic_member_error,
};
use crate::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortPayloadOverrides,
    HashingPortReturn, IHashingPort, SharedHashingPort, build_hashing_port_payload,
};

use super::test_contracts::FixedProducerOutputPort;
use super::test_reference_port::ReferenceTestHashingPort;
use super::{
    HashingConsumerContractCheck, HashingConsumerContractDepsOverrides,
    HashingConsumerContractError, HashingConsumerContractParamsOverrides,
    HashingConsumerContractPayloadOverrides, HashingConsumerContractRegressionCaseOverrides,
    HashingConsumerRegressionExpectation, build_hashing_consumer_contract_deps,
    build_hashing_consumer_contract_params, build_hashing_consumer_contract_payload,
    build_hashing_consumer_contract_regression_case, run_hashing_consumer_contract,
};

struct SwallowingRefusalPort;

impl IHashingPort for SwallowingRefusalPort {
    fn invoke(&self, params: HashingPortParams, _payload: HashingPortPayload) -> HashingPortReturn {
        Err(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides {
                        operation: Some(params.operation_kind()),
                        detail_code: Some(901),
                    },
                )),
                unconsumed_single_use_inputs: Vec::new(),
            },
        }))
    }
}

/// Covers: CR-02@v3, BRANCH-CONSUMER-CONTRACT-ZERO-CASE-BUDGET-REFUSED
/// Contract: run_hashing_consumer_contract refuses generated_cases_per_check == 0 ahead of executing regression or seeded proptest suites with ZeroConsumerCasesExecuted on CommitMerkle.
/// Arrange: CtMerkle consumer-contract deps, generated_cases_per_check 0, and a default regression payload.
/// Act: invoke run_hashing_consumer_contract with generated_cases_per_check 0.
/// Assert: returns Err(HashingConsumerContractError) equal to the whole expected ZeroConsumerCasesExecuted CommitMerkle zero-budget error.
#[test]
fn consumer_contract_runner_refuses_zero_case_generation_budget() {
    // Arrange
    let ct_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: build_hashing_member_declaration(Default::default()),
    });
    let deps = build_hashing_consumer_contract_deps(ct_port, Default::default());
    let params = build_hashing_consumer_contract_params(HashingConsumerContractParamsOverrides {
        seed: None,
        generated_cases_per_check: Some(0),
    });
    let payload = build_hashing_consumer_contract_payload(Default::default());

    // Act
    let err = run_hashing_consumer_contract(&deps, params, payload)
        .expect_err("zero consumer budget must fail");

    // Assert
    assert_eq!(
        err,
        HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::ZeroConsumerCasesExecuted,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from("generated_cases_per_check must be >= 1"),
        }
    );
} // consumer_contract_runner_refuses_zero_case_generation_budget

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CONSUMER-CONTRACT-REGRESSION-OR-GENERATED-FAILURE@v2
/// Contract: run_hashing_consumer_contract halts immediately naming AcceptedFormCombinationSucceeds when an accepted form fails, MalformedOrInvalidValueRefused when a refusal case succeeds, and SingleUseInputsRecoveredOnRefusal when a refusing port drops unconsumed SingleUseWrapper inputs.
/// Arrange: SwallowingRefusalPort (dropping single-use wrappers and refusing accepted forms), FixedProducerOutputPort (accepting ResumeByKey), and three targeted regression cases.
/// Act: invoke run_hashing_consumer_contract on each faulty regression scenario.
/// Assert: each run fails with whole-error equality against its exact expected HashingConsumerContractError.
#[test]
fn consumer_contract_runner_classifies_accepted_refusal_and_single_use_recovery_failures() {
    // Arrange
    let swallowing_port: SharedHashingPort = Arc::new(SwallowingRefusalPort);
    let permissive_port: SharedHashingPort = Arc::new(FixedProducerOutputPort {
        output: build_hashing_output(HashingOutputOverrides::default()),
    });
    let swallowing_deps = build_hashing_consumer_contract_deps(swallowing_port, Default::default());
    let permissive_deps = build_hashing_consumer_contract_deps(permissive_port, Default::default());
    let params = build_hashing_consumer_contract_params(HashingConsumerContractParamsOverrides {
        seed: None,
        generated_cases_per_check: Some(1),
    });

    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 8,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let sent_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xAB_u8; 8]),
            },
        ))),
    });
    let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xAB_u8; 8]),
            },
        ))),
    });
    let su_prod = build_hashing_single_use_input_product(
        HashingSingleUseInputProductConstructorParamsOverrides {
            form: None,
            view: Some(HashingSingleUseInputView {
                single_use_input: sent_su,
            }),
        },
    );
    let su_recovery_reg = build_hashing_consumer_contract_regression_case(
        HashingConsumerContractRegressionCaseOverrides {
            expectation: Some(HashingConsumerRegressionExpectation::FailsWithValueRefusal),
            plan_params: Some(HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::Classical128,
                domain_tag: build_hashing_domain_tag(Default::default()),
                secret_output_form: None,
            }),
            payload: Some(build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
                    },
                )),
            })),
            expected_recovered_single_use_inputs: Some(vec![expected_su]),
        },
    );
    let resume_reg = build_hashing_consumer_contract_regression_case(
        HashingConsumerContractRegressionCaseOverrides {
            expectation: Some(HashingConsumerRegressionExpectation::FailsWithValueRefusal),
            plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
            payload: Some(build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::ResumeByKey),
            })),
            expected_recovered_single_use_inputs: Some(Vec::new()),
        },
    );

    // Act
    let accepted_err = run_hashing_consumer_contract(
        &swallowing_deps,
        params,
        build_hashing_consumer_contract_payload(HashingConsumerContractPayloadOverrides {
            regression_cases: Some(vec![build_hashing_consumer_contract_regression_case(
                Default::default(),
            )]),
        }),
    )
    .expect_err("refusing an accepted form must fail AcceptedFormCombinationSucceeds");
    let su_err = run_hashing_consumer_contract(
        &swallowing_deps,
        params,
        build_hashing_consumer_contract_payload(HashingConsumerContractPayloadOverrides {
            regression_cases: Some(vec![su_recovery_reg]),
        }),
    )
    .expect_err("dropped single-use input must fail SingleUseInputsRecoveredOnRefusal");
    let permissive_err = run_hashing_consumer_contract(
        &permissive_deps,
        params,
        build_hashing_consumer_contract_payload(HashingConsumerContractPayloadOverrides {
            regression_cases: Some(vec![resume_reg]),
        }),
    )
    .expect_err("accepting ResumeByKey must fail MalformedOrInvalidValueRefused");

    // Assert
    assert_eq!(
        accepted_err,
        HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::AcceptedFormCombinationSucceeds,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from(
                "regression_succeeds: accepted case failed with HashingError(disposition=value_refusal, cause=member_source(member_identifier=ct_merkle, source=hashing_synthetic_member_error(operation=commit_merkle, detail_code=901)), unconsumed_single_use_inputs=[])"
            ),
        }
    );
    assert_eq!(
        su_err,
        HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::SingleUseInputsRecoveredOnRefusal,
            operation: HashingOperationKind::DigestBytes64,
            detail: String::from(
                "regression_value_refusal: recovered 0 single-use wrappers, expected 1 matching wrappers"
            ),
        }
    );
    assert_eq!(
        permissive_err,
        HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::MalformedOrInvalidValueRefused,
            operation: HashingOperationKind::AuditCustodyResponse,
            detail: String::from(
                "regression_value_refusal: port unexpectedly accepted refusal case"
            ),
        }
    );
} // consumer_contract_runner_classifies_accepted_refusal_and_single_use_recovery_failures

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-VERIFIED@v2
/// Contract: run_hashing_consumer_contract replays persisted Succeeds and FailsWithValueRefusal regression cases ahead of accepted-form, unaccepted-descriptor, declared-bound, malformed-value, corrupted-domain, ResumeByKey, and constant-time single-use recovery checks across both CtMerkle and Blake3Bao declarations.
/// Arrange: CtMerkle and Blake3Bao reference ports, one Succeeds and one single-use FailsWithValueRefusal regression case on CtMerkle, and generated_cases_per_check 1.
/// Act: execute run_hashing_consumer_contract for both CtMerkle and Blake3Bao declarations.
/// Assert: both consumer-contract runs succeed with non-zero checked cases_verified >= 30.
#[test]
fn consumer_contract_runner_verifies_all_consumer_checks_across_ct_merkle_and_blake3_bao() {
    // Arrange
    let ct_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_public_input_bytes: Some(32_768),
            max_secret_input_bytes: Some(512),
            max_single_use_input_bytes: Some(512),
            max_verified_slice_bytes: Some(16_384),
            max_domain_tag_bytes: Some(64),
            max_xof_output_bytes: Some(512),
            max_secret_xof_output_bytes: Some(512),
            ..Default::default()
        });
    let ct_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: ct_decl.clone(),
    });
    let bao_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            accepted_codec_kinds: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
            accepted_byte_input_roles: Some(BTreeSet::from([
                HashingByteInputRole::AsServedPlaintext,
                HashingByteInputRole::EncryptedPayload,
                HashingByteInputRole::HeaderSidecar,
                HashingByteInputRole::DomainMessage,
            ])),
            accepted_customization_modes: Some(BTreeSet::from([
                HashingCustomizationMode::DomainSeparated,
            ])),
            max_public_input_bytes: Some(16_384),
            max_secret_input_bytes: Some(256),
            max_single_use_input_bytes: Some(256),
            max_verified_slice_bytes: Some(8_192),
            max_domain_tag_bytes: Some(48),
            max_xof_output_bytes: Some(256),
            max_secret_xof_output_bytes: Some(256),
            ..Default::default()
        });
    let bao_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: bao_decl.clone(),
    });
    let ct_deps = build_hashing_consumer_contract_deps(
        ct_port,
        HashingConsumerContractDepsOverrides {
            declaration: Some(ct_decl),
        },
    );
    let bao_deps = build_hashing_consumer_contract_deps(
        bao_port,
        HashingConsumerContractDepsOverrides {
            declaration: Some(bao_decl),
        },
    );
    let params = build_hashing_consumer_contract_params(HashingConsumerContractParamsOverrides {
        seed: Some([0x88_u8; 32]),
        generated_cases_per_check: Some(1),
    });
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 8,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let sent_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xCD_u8; 8]),
            },
        ))),
    });
    let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xCD_u8; 8]),
            },
        ))),
    });
    let su_prod = build_hashing_single_use_input_product(
        HashingSingleUseInputProductConstructorParamsOverrides {
            form: None,
            view: Some(HashingSingleUseInputView {
                single_use_input: sent_su,
            }),
        },
    );
    let refusal_reg = build_hashing_consumer_contract_regression_case(
        HashingConsumerContractRegressionCaseOverrides {
            expectation: Some(HashingConsumerRegressionExpectation::FailsWithValueRefusal),
            plan_params: Some(HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::Classical128,
                domain_tag: build_hashing_domain_tag(Default::default()),
                secret_output_form: None,
            }),
            payload: Some(build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
                    },
                )),
            })),
            expected_recovered_single_use_inputs: Some(vec![expected_su]),
        },
    );
    let ct_payload =
        build_hashing_consumer_contract_payload(HashingConsumerContractPayloadOverrides {
            regression_cases: Some(vec![
                build_hashing_consumer_contract_regression_case(Default::default()),
                refusal_reg,
            ]),
        });
    let bao_payload = build_hashing_consumer_contract_payload(Default::default());

    // Act
    let ct_ok = run_hashing_consumer_contract(&ct_deps, params, ct_payload)
        .expect("CtMerkle consumer contract must pass");
    let bao_ok = run_hashing_consumer_contract(&bao_deps, params, bao_payload)
        .expect("Blake3Bao consumer contract must pass");

    // Assert
    assert!(ct_ok.cases_verified >= 30);
    assert!(bao_ok.cases_verified >= 30);
} // consumer_contract_runner_verifies_all_consumer_checks_across_ct_merkle_and_blake3_bao
