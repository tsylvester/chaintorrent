//! Unit tests covering per-operation output conformance failures (`BRANCH-PRODUCER-OUTPUT-CONFORMANCE-FAILED`) of `run_claim_verifier_producer_contract` in [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, SingleUseFormDescriptor,
    build_single_use_commit_receipt,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, ClaimVoucherReceiptParams,
    VoucherNonceConstructorParamsOverrides, arb_malformed_claim_voucher_product,
    build_caip2_chain_id, build_voucher_nonce,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::acceptance::ClaimVerifierKeyStatusExpectation;
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierOutput,
    ClaimVerifierOutputBody, ClaimVerifierPlanParamsConstructorParamsOverrides,
    IssuedClaimVoucherOutputConstructorParamsOverrides, IssuedVoucherOutputFormOverrides,
    QueriedVerifierKeysOutputFormOverrides, VerifiedClaimVoucherOutputConstructorParamsOverrides,
    VerifierKeyQueryOutputConstructorParamsOverrides, VerifierKeyRecordConstructorParamsOverrides,
    VerifierKeySetConstructorParamsOverrides, VerifierKeyStatus,
    VoucherDeduplicationIdentityConstructorParamsOverrides, build_claim_verifier_plan_params,
    build_issued_claim_voucher_output, build_issued_voucher_output_form,
    build_queried_verifier_keys_output_form, build_verified_claim_voucher_output,
    build_verified_voucher_output_form, build_verifier_key_query_output, build_verifier_key_record,
    build_verifier_key_set, build_voucher_deduplication_identity,
};

use super::interface_contract::{
    ClaimVerifierProducerContractCase, ClaimVerifierProducerContractDeps,
    ClaimVerifierProducerContractError, ClaimVerifierProducerContractPayload,
};
use super::mock::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierProducerContractCaseOverrides,
    ClaimVerifierProducerContractParamsOverrides, build_claim_verifier_call_deps,
    build_claim_verifier_producer_contract_case, build_claim_verifier_producer_contract_params,
    build_claim_verifier_producer_contract_payload,
};
use super::run_claim_verifier_producer_contract;
use super::test_fixtures::{
    PQ_KEY_ID, active_classical_key, active_pq_key, alt_active_pq_key,
    build_matching_base_dual_voucher, build_query_plan_and_payload,
    build_verify_base_plan_and_payload,
};
use super::test_harness::{ScriptedPort, poll_ready};

fn sample_malformed_voucher(
    form: ClaimVoucherFormDescriptor,
) -> Result<ClaimVoucherProduct, Box<dyn Error>> {
    let mut runner = TestRunner::deterministic();
    let tree = arb_malformed_claim_voucher_product(form)
        .new_tree(&mut runner)
        .map_err(|reason| format!("malformed voucher strategy failed: {reason}"))?;
    Ok(tree.current())
}

/// Covers: PC-03, PC-04, PC-06@v2, PC-07, X33, BRANCH-PRODUCER-OUTPUT-CONFORMANCE-FAILED
/// Contract: producer contract detects commit-receipt mismatch, malformed issued voucher decode failure, issued voucher metadata/TTL mismatch, queried-key filter mismatch, malformed verified voucher decode failure, and verified voucher metadata/key-admission mismatch.
/// Arrange: six scripted ports injecting each distinct per-operation conformance fault across IssuedVoucher, QueriedKeys, and VerifiedVoucher.
/// Act: invoke run_claim_verifier_producer_contract against each faulty scripted port.
/// Assert: each run fails with the exact typed variant (ProofMaterialCommitReceiptMismatch, VoucherDecodeFailed, VoucherMetadataMismatch, or QueriedKeysFilterMismatch).
#[test]
fn producer_contract_detects_all_output_conformance_failures() -> Result<(), Box<dyn Error>> {
    // Arrange
    let params = build_claim_verifier_producer_contract_params(
        ClaimVerifierProducerContractParamsOverrides::default(),
    );
    let wrong_commit_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 48,
        },
    };
    let wrong_commit_port = ScriptedPort::shared(move |_, _| {
        let issued =
            build_issued_claim_voucher_output(IssuedClaimVoucherOutputConstructorParamsOverrides {
                proof_material_commit_receipt: Some(build_single_use_commit_receipt(
                    SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(wrong_commit_form),
                        commit_mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                )),
                ..Default::default()
            });
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::IssuedVoucher(issued),
        })
    });
    let malformed_issued_sample =
        sample_malformed_voucher(ClaimVoucherFormDescriptor::BaseDualSigned)?;
    let expected_issued_decode_err = malformed_issued_sample
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        })
        .err()
        .ok_or("malformed issued voucher sample must fail decode_receipt")?;
    let malformed_issued_voucher = std::sync::Mutex::new(Some(malformed_issued_sample));
    let malformed_issued_port = ScriptedPort::shared(move |_, _| {
        let voucher = malformed_issued_voucher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let issued =
            build_issued_claim_voucher_output(IssuedClaimVoucherOutputConstructorParamsOverrides {
                voucher,
                ..Default::default()
            });
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::IssuedVoucher(issued),
        })
    });
    let ttl_exceeded_port = ScriptedPort::shared(|_, _| {
        let voucher = build_matching_base_dual_voucher(10);
        let dedup = build_voucher_deduplication_identity(
            VoucherDeduplicationIdentityConstructorParamsOverrides {
                voucher_nonce: Some(build_voucher_nonce(
                    VoucherNonceConstructorParamsOverrides {
                        replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                        nonce: Some(10),
                    },
                )),
                ..Default::default()
            },
        );
        let issued =
            build_issued_claim_voucher_output(IssuedClaimVoucherOutputConstructorParamsOverrides {
                output_form: Some(build_issued_voucher_output_form(
                    IssuedVoucherOutputFormOverrides::default(),
                )),
                voucher: Some(voucher),
                deduplication_identity: Some(dedup),
                claim_set_root: Some(build_ct_merkle_512_root(
                    CtMerkle512RootConstructorParamsOverrides::default(),
                )),
                covered_record_count: Some(1),
                signing_pq_key: Some(active_pq_key()),
                signing_classical_key: Some(Some(active_classical_key())),
                proof_material_commit_receipt: Some(build_single_use_commit_receipt(
                    SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                            secret_form: SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 32,
                            },
                        }),
                        commit_mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                )),
            });
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::IssuedVoucher(issued),
        })
    });
    let unfiltered_query_port = ScriptedPort::shared(|_, _| {
        let output =
            build_verifier_key_query_output(VerifierKeyQueryOutputConstructorParamsOverrides {
                output_form: Some(build_queried_verifier_keys_output_form(
                    QueriedVerifierKeysOutputFormOverrides::default(),
                )),
                keys: Some(build_verifier_key_set(
                    VerifierKeySetConstructorParamsOverrides {
                        records: Some(vec![active_pq_key(), alt_active_pq_key()]),
                    },
                )),
            });
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::QueriedKeys(output),
        })
    });
    let malformed_verified_sample =
        sample_malformed_voucher(ClaimVoucherFormDescriptor::BaseDualSigned)?;
    let expected_verified_decode_err = malformed_verified_sample
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        })
        .err()
        .ok_or("malformed verified voucher sample must fail decode_receipt")?;
    let malformed_verified_voucher = std::sync::Mutex::new(Some(malformed_verified_sample));
    let malformed_verified_port = ScriptedPort::shared(move |_, _| {
        let voucher = malformed_verified_voucher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let verified = build_verified_claim_voucher_output(
            VerifiedClaimVoucherOutputConstructorParamsOverrides {
                voucher,
                ..Default::default()
            },
        );
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::VerifiedVoucher(verified),
        })
    });
    let rotated_disallowed_verified_port = ScriptedPort::shared(|_, _| {
        let voucher = build_matching_base_dual_voucher(11);
        let rotated_pq = build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
            verifier_key_id: Some(PQ_KEY_ID),
            status: Some(VerifierKeyStatus::Rotated),
            ..Default::default()
        });
        let verified = build_verified_claim_voucher_output(
            VerifiedClaimVoucherOutputConstructorParamsOverrides {
                output_form: Some(build_verified_voucher_output_form(Default::default())),
                voucher: Some(voucher),
                deduplication_identity: Some(build_voucher_deduplication_identity(
                    VoucherDeduplicationIdentityConstructorParamsOverrides {
                        chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::Eip155),
                                chain_id: Some(8_453),
                            },
                        )),
                        registry_contract: None,
                        verifier_key_id: Some(PQ_KEY_ID),
                        voucher_nonce: Some(build_voucher_nonce(
                            VoucherNonceConstructorParamsOverrides {
                                replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                                nonce: Some(11),
                            },
                        )),
                    },
                )),
                proof_class: Some(ClaimProofClassIdentifier::Provenance),
                claim_set_root: Some(build_ct_merkle_512_root(
                    CtMerkle512RootConstructorParamsOverrides::default(),
                )),
                verified_pq_key: Some(rotated_pq),
                verified_classical_key: Some(Some(active_classical_key())),
            },
        );
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::VerifiedVoucher(verified),
        })
    });

    // Act
    let commit_err = poll_ready(run_claim_verifier_producer_contract(
        &ClaimVerifierProducerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    wrong_commit_port,
                )])),
            }),
        },
        params.clone(),
        build_claim_verifier_producer_contract_payload(Default::default()),
    ))?;
    let malformed_issued_err = poll_ready(run_claim_verifier_producer_contract(
        &ClaimVerifierProducerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    malformed_issued_port,
                )])),
            }),
        },
        params.clone(),
        build_claim_verifier_producer_contract_payload(Default::default()),
    ))?;
    let short_ttl_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            max_voucher_ttl_seconds: Some(300),
            ..Default::default()
        });
    let ttl_err = poll_ready(run_claim_verifier_producer_contract(
        &ClaimVerifierProducerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    ttl_exceeded_port,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierProducerContractPayload {
            cases: vec![build_claim_verifier_producer_contract_case(
                ClaimVerifierProducerContractCaseOverrides {
                    plan_params: Some(short_ttl_plan),
                    ..Default::default()
                },
            )],
        },
    ))?;
    let (query_plan, query_payload) = build_query_plan_and_payload(Some(PQ_KEY_ID));
    let filter_err = poll_ready(run_claim_verifier_producer_contract(
        &ClaimVerifierProducerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    unfiltered_query_port,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierProducerContractPayload {
            cases: vec![ClaimVerifierProducerContractCase {
                plan_params: query_plan,
                key_status_expectation: ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                payload: query_payload,
            }],
        },
    ))?;
    let (verify_plan_a, verify_payload_a) = build_verify_base_plan_and_payload(
        build_matching_base_dual_voucher(12),
        VerifierKeyStatus::Active,
    );
    let malformed_verified_err = poll_ready(run_claim_verifier_producer_contract(
        &ClaimVerifierProducerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    malformed_verified_port,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierProducerContractPayload {
            cases: vec![ClaimVerifierProducerContractCase {
                plan_params: verify_plan_a,
                key_status_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Active,
                },
                payload: verify_payload_a,
            }],
        },
    ))?;
    let (_, verify_payload_b) = build_verify_base_plan_and_payload(
        build_matching_base_dual_voucher(11),
        VerifierKeyStatus::Rotated,
    );
    let verify_plan_no_rotated =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            allow_rotated_keys_for_verification: Some(false),
            ..Default::default()
        });
    let verified_meta_err = poll_ready(run_claim_verifier_producer_contract(
        &ClaimVerifierProducerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    rotated_disallowed_verified_port,
                )])),
            }),
        },
        params,
        ClaimVerifierProducerContractPayload {
            cases: vec![ClaimVerifierProducerContractCase {
                plan_params: verify_plan_no_rotated,
                key_status_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Active,
                },
                payload: verify_payload_b,
            }],
        },
    ))?;

    // Assert
    assert_eq!(
        commit_err,
        Err(
            ClaimVerifierProducerContractError::ProofMaterialCommitReceiptMismatch {
                case_index: 0,
                expected_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 32,
                    },
                },
                actual_form: wrong_commit_form,
            }
        )
    );
    assert_eq!(
        malformed_issued_err,
        Err(ClaimVerifierProducerContractError::VoucherDecodeFailed {
            case_index: 0,
            operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            reason: expected_issued_decode_err,
        })
    );
    assert_eq!(
        ttl_err,
        Err(
            ClaimVerifierProducerContractError::VoucherMetadataMismatch {
                case_index: 0,
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            }
        )
    );
    assert_eq!(
        filter_err,
        Err(ClaimVerifierProducerContractError::QueriedKeysFilterMismatch { case_index: 0 })
    );
    assert_eq!(
        malformed_verified_err,
        Err(ClaimVerifierProducerContractError::VoucherDecodeFailed {
            case_index: 0,
            operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
            reason: expected_verified_decode_err,
        })
    );
    assert_eq!(
        verified_meta_err,
        Err(
            ClaimVerifierProducerContractError::VoucherMetadataMismatch {
                case_index: 0,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
            }
        )
    );
    Ok(())
} // producer_contract_detects_all_output_conformance_failures
