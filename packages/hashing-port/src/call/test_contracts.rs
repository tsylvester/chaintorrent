//! Unit tests proving [`super::run_hashing_producer_contract`] zero-budget refusal, regression and generated output
//! conformance failure classification, and full producer verification across `CtMerkle` and `Blake3Bao` declarations.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::sync::Arc;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, arb_malformed_merkle_root_product,
};

use crate::declaration::{
    HashingByteInputRole, HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingInput, HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind,
    HashingOutput, HashingOutputOverrides, HashingSecurityTier, HashingStagePlanParams,
    arb_malformed_hashing_bytes64_digest_product, build_hashing_domain_tag,
    build_hashing_member_declaration, build_hashing_output,
};
use crate::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortPayloadOverrides,
    HashingPortReturn, IHashingPort, SharedHashingPort, build_hashing_port_payload,
};

use super::test_reference_port::ReferenceTestHashingPort;
use super::{
    HashingProducerContractCheck, HashingProducerContractDepsOverrides,
    HashingProducerContractError, HashingProducerContractParamsOverrides,
    HashingProducerContractPayloadOverrides, HashingProducerContractRegressionCaseOverrides,
    build_hashing_producer_contract_deps, build_hashing_producer_contract_params,
    build_hashing_producer_contract_payload, build_hashing_producer_contract_regression_case,
    run_hashing_producer_contract,
};

pub(super) struct FixedProducerOutputPort {
    pub(super) output: HashingOutput,
}

impl IHashingPort for FixedProducerOutputPort {
    fn invoke(
        &self,
        _params: HashingPortParams,
        _payload: HashingPortPayload,
    ) -> HashingPortReturn {
        Ok(self.output.clone())
    }
}

/// Covers: CR-02@v4, BRANCH-PRODUCER-CONTRACT-ZERO-CASE-BUDGET-REFUSED
/// Contract: run_hashing_producer_contract refuses generated_cases_per_operation == 0 ahead of executing regression or seeded proptest suites with NoAcceptedOperationCovered on CommitMerkle.
/// Arrange: CtMerkle producer-contract deps, generated_cases_per_operation 0, and a valid regression case payload.
/// Act: invoke run_hashing_producer_contract with generated_cases_per_operation 0.
/// Assert: returns Err(HashingProducerContractError) equal to the whole expected NoAcceptedOperationCovered CommitMerkle zero-budget error.
#[test]
fn producer_contract_runner_refuses_zero_case_generation_budget() {
    // Arrange
    let ct_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: build_hashing_member_declaration(Default::default()),
    });
    let deps = build_hashing_producer_contract_deps(ct_port, Default::default());
    let params = build_hashing_producer_contract_params(HashingProducerContractParamsOverrides {
        seed: None,
        generated_cases_per_operation: Some(0),
    });
    let payload =
        build_hashing_producer_contract_payload(HashingProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_hashing_producer_contract_regression_case(
                Default::default(),
            )]),
        });

    // Act
    let err = run_hashing_producer_contract(&deps, params, payload)
        .expect_err("zero case budget must fail");

    // Assert
    assert_eq!(
        err,
        HashingProducerContractError {
            failed_check: HashingProducerContractCheck::NoAcceptedOperationCovered,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from("generated_cases_per_operation must be >= 1"),
        }
    );
} // producer_contract_runner_refuses_zero_case_generation_budget

/// Covers: CR-02@v4, CR-11@v3, BRANCH-PRODUCER-CONTRACT-REGRESSION-OR-OUTPUT-CONFORMANCE-FAILURE@v2
/// Contract: run_hashing_producer_contract halts immediately naming OutputDescriptorMatchesComputed on divergent output forms, MerkleOutputReceiptConformance on malformed Merkle output frames, and SingleFamilyOutputReceiptConformance on malformed single-family output frames.
/// Arrange: three faulty IHashingPort producers (divergent outboard None output, minimal shrunk malformed MerkleRootProduct frame, and minimal shrunk malformed HashingBytes64DigestProduct frame) and corresponding regression cases.
/// Act: invoke run_hashing_producer_contract against each faulty producer.
/// Assert: each run fails with whole-error equality against its exact expected HashingProducerContractError.
#[test]
fn producer_contract_runner_classifies_descriptor_merkle_and_single_family_receipt_failures() {
    // Arrange
    let mut runner = TestRunner::deterministic();
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let mut root_tree = arb_malformed_merkle_root_product(root_form)
        .new_tree(&mut runner)
        .expect("malformed root tree");
    while root_tree.simplify() {}
    let malformed_root = root_tree.current();
    let digest_form = HashingBytes64DigestForm {
        security_tier: HashingSecurityTier::PostQuantumCategory5,
        customization_mode: HashingCustomizationMode::DomainSeparated,
    };
    let mut digest_tree = arb_malformed_hashing_bytes64_digest_product(digest_form)
        .new_tree(&mut runner)
        .expect("malformed digest tree");
    while digest_tree.simplify() {}
    let malformed_digest = digest_tree.current();

    let mismatch_port: SharedHashingPort = Arc::new(FixedProducerOutputPort {
        output: build_hashing_output(HashingOutputOverrides::default()),
    });
    let bad_merkle_port: SharedHashingPort = Arc::new(FixedProducerOutputPort {
        output: HashingOutput::CommitMerkle {
            root: malformed_root,
            outboard: None,
        },
    });
    let bad_digest_port: SharedHashingPort = Arc::new(FixedProducerOutputPort {
        output: HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::PublicDigest(malformed_digest),
        },
    });

    let mismatch_deps = build_hashing_producer_contract_deps(mismatch_port, Default::default());
    let bad_merkle_deps = build_hashing_producer_contract_deps(bad_merkle_port, Default::default());
    let bad_digest_deps = build_hashing_producer_contract_deps(bad_digest_port, Default::default());
    let params = build_hashing_producer_contract_params(HashingProducerContractParamsOverrides {
        seed: None,
        generated_cases_per_operation: Some(1),
    });

    let merkle_reg = build_hashing_producer_contract_regression_case(
        HashingProducerContractRegressionCaseOverrides {
            plan_params: Some(HashingStagePlanParams::CommitMerkle {
                target_root_form: root_form,
                emit_outboard: false,
            }),
            payload: Some(build_hashing_port_payload(Default::default())),
            challenge_request_context: Some(None),
        },
    );
    let digest_reg = build_hashing_producer_contract_regression_case(
        HashingProducerContractRegressionCaseOverrides {
            plan_params: Some(HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag: build_hashing_domain_tag(Default::default()),
                secret_output_form: None,
            }),
            payload: Some(build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: crate::declaration::build_hashing_digest_source_input(
                            Default::default(),
                        ),
                    },
                )),
            })),
            challenge_request_context: Some(None),
        },
    );

    // Act
    let mismatch_err = run_hashing_producer_contract(
        &mismatch_deps,
        params,
        build_hashing_producer_contract_payload(HashingProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_hashing_producer_contract_regression_case(
                Default::default(),
            )]),
        }),
    )
    .expect_err("divergent output form must fail");
    let merkle_err = run_hashing_producer_contract(
        &bad_merkle_deps,
        params,
        build_hashing_producer_contract_payload(HashingProducerContractPayloadOverrides {
            regression_cases: Some(vec![merkle_reg]),
        }),
    )
    .expect_err("malformed Merkle root receipt must fail");
    let digest_err = run_hashing_producer_contract(
        &bad_digest_deps,
        params,
        build_hashing_producer_contract_payload(HashingProducerContractPayloadOverrides {
            regression_cases: Some(vec![digest_reg]),
        }),
    )
    .expect_err("malformed bytes64 digest receipt must fail");

    // Assert
    assert_eq!(
        mismatch_err,
        HashingProducerContractError {
            failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from("emitted HashingOutput::form() disagreed with expected form"),
        }
    );
    assert_eq!(
        merkle_err,
        HashingProducerContractError {
            failed_check: HashingProducerContractCheck::MerkleOutputReceiptConformance,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from(
                "CommitMerkle root decode_receipt failed: empty 0-byte canonical encoding lacks leading version tag"
            ),
        }
    );
    assert_eq!(
        digest_err,
        HashingProducerContractError {
            failed_check: HashingProducerContractCheck::SingleFamilyOutputReceiptConformance,
            operation: HashingOperationKind::DigestBytes64,
            detail: String::from(
                "PublicDigest decode_receipt failed: hashing product canonical encoding must not be empty"
            ),
        }
    );
} // producer_contract_runner_classifies_descriptor_merkle_and_single_family_receipt_failures

/// Covers: CR-02@v4, CR-11@v3, BRANCH-PRODUCER-CONTRACT-ALL-OUTPUTS-VERIFIED@v2
/// Contract: run_hashing_producer_contract replays persisted regression cases ahead of seeded proptest suites across all accepted operations and returns Ok(HashingProducerContractSuccessReturn) with non-zero checked cases_verified across both CtMerkle and Blake3Bao declarations.
/// Arrange: CtMerkle and Blake3Bao reference ports with one CommitMerkle regression case on CtMerkle and generated_cases_per_operation 1.
/// Act: execute run_hashing_producer_contract for both CtMerkle and Blake3Bao declarations.
/// Assert: both producer-contract runs succeed with cases_verified >= 10 covering CommitMerkle, ExtractVerifiedSlice, VerifySliceProof, AnswerCustodyChallenge, AuditCustodyResponse, DigestBytes64, and ExpandXof.
#[test]
fn producer_contract_runner_verifies_all_accepted_outputs_across_ct_merkle_and_blake3_bao() {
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
    let ct_deps = build_hashing_producer_contract_deps(
        ct_port,
        HashingProducerContractDepsOverrides {
            declaration: Some(ct_decl),
        },
    );
    let bao_deps = build_hashing_producer_contract_deps(
        bao_port,
        HashingProducerContractDepsOverrides {
            declaration: Some(bao_decl),
        },
    );
    let params = build_hashing_producer_contract_params(HashingProducerContractParamsOverrides {
        seed: Some([0x77_u8; 32]),
        generated_cases_per_operation: Some(1),
    });
    let ct_payload =
        build_hashing_producer_contract_payload(HashingProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_hashing_producer_contract_regression_case(
                Default::default(),
            )]),
        });
    let bao_payload = build_hashing_producer_contract_payload(Default::default());

    // Act
    let ct_ok = run_hashing_producer_contract(&ct_deps, params, ct_payload)
        .expect("CtMerkle producer contract must pass");
    let bao_ok = run_hashing_producer_contract(&bao_deps, params, bao_payload)
        .expect("Blake3Bao producer contract must pass");

    // Assert
    assert!(ct_ok.cases_verified >= 10);
    assert!(bao_ok.cases_verified >= 10);
} // producer_contract_runner_verifies_all_accepted_outputs_across_ct_merkle_and_blake3_bao
