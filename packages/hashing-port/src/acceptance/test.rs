//! Unit tests proving operation-kind envelope, Option C1 universal `CtMerkle512_4kV1`, and `CommitmentSchemeId`
//! composition refusals for [`super::accept_hashing_forms`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
    MerkleOutboardForm, MerkleRootForm, MerkleVerificationSecretFormOverrides,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode, build_merkle_verification_secret_form,
};

use crate::declaration::{
    HashingByteInputFormOverrides, HashingByteInputRole, HashingInputForm, HashingInputSlot,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind,
    HashingSliceRangeFormOverrides, HashingStagePlanParams, build_hashing_byte_input_form,
    build_hashing_member_declaration, build_hashing_slice_range_form,
};

use super::{
    HashingAcceptanceParamsOverrides, HashingAcceptancePayloadOverrides, HashingCompositionRefusal,
    accept_hashing_forms, build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload,
};

/// Covers: IC-05, BRANCH-OPERATION-KIND-MISMATCH
/// Contract: accept_hashing_forms refuses mismatched HashingStagePlanParams and HashingInputForm operation kinds ahead of per-operation slot checks.
/// Arrange: default CommitMerkle stage plan parameters paired with an AuditCustodyResponse input form, and AuditCustodyResponse stage plan parameters paired with a default CommitMerkle input form.
/// Act: invoke accept_hashing_forms on each mismatched (params, payload) pair.
/// Assert: returns Err(HashingCompositionRefusal::OperationKindMismatch) naming the expected and actual HashingOperationKind variants.
#[test]
fn accept_hashing_forms_refuses_mismatched_stage_and_input_operation_kinds() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let cases = [
        (
            "commit_merkle_stage_vs_audit_custody_input",
            build_hashing_acceptance_params(Default::default()),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AuditCustodyResponse {
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::OperationKindMismatch {
                expected_operation: HashingOperationKind::CommitMerkle,
                actual_operation: HashingOperationKind::AuditCustodyResponse,
            },
        ),
        (
            "audit_custody_stage_vs_commit_merkle_input",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::AuditCustodyResponse),
            }),
            build_hashing_acceptance_payload(Default::default()),
            HashingCompositionRefusal::OperationKindMismatch {
                expected_operation: HashingOperationKind::AuditCustodyResponse,
                actual_operation: HashingOperationKind::CommitMerkle,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let actual = accept_hashing_forms(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected_refusal), "{case_name}");
    }
} // accept_hashing_forms_refuses_mismatched_stage_and_input_operation_kinds

/// Covers: IC-05, CR-02, BRANCH-OPTION-C1-REQUIRES-CT-MERKLE-512
/// Contract: accept_hashing_forms refuses Public plaintext and ClaimSet Option C1 forms on non-CtMerkle512_4kV1 declarations ahead of capability-slice checks.
/// Arrange: Blake3Bao1k member declarations paired with CommitMerkle, ExtractVerifiedSlice, VerifySliceProof, and AnswerCustodyChallenge Option C1 inputs.
/// Act: invoke accept_hashing_forms for each Option C1 universal CtMerkle512_4kV1 target or input case.
/// Assert: every case returns Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512) with the exact role, disclosure_mode, and Blake3Bao1k scheme.
#[test]
fn accept_hashing_forms_enforces_option_c1_universal_ct_merkle_512_ahead_of_capability_slices() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let blake3_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });
    let cases = [
        (
            "commit_merkle_plaintext_public_on_blake3",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl.clone()),
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                }),
            }),
            build_hashing_acceptance_payload(Default::default()),
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::Plaintext,
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "commit_merkle_claim_set_on_blake3",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl.clone()),
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::ClaimSet {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    emit_outboard: false,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::ClaimSetTranscript),
                        max_payload_bytes: None,
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::ClaimSet,
                disclosure_mode: None,
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "extract_verified_slice_plaintext_public_outboard_on_blake3",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl.clone()),
                stage_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExtractVerifiedSlice {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    slice_range: build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(4_096),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::Plaintext,
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "verify_slice_proof_plaintext_public_candidate_on_blake3",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl.clone()),
                stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::VerifySliceProof {
                    expected_root: MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::Plaintext,
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "answer_custody_challenge_plaintext_public_outboard_on_blake3",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl.clone()),
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AnswerCustodyChallenge {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::Plaintext,
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "answer_custody_challenge_unkeyed_plaintext_without_outboard_on_blake3",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl),
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AnswerCustodyChallenge {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: None,
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::Plaintext,
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let actual = accept_hashing_forms(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected_refusal), "{case_name}");
    }
} // accept_hashing_forms_enforces_option_c1_universal_ct_merkle_512_ahead_of_capability_slices

/// Covers: IC-05, CR-02, BRANCH-COMMITMENT-SCHEME-MISMATCH
/// Contract: accept_hashing_forms refuses scheme-bearing target and input slot forms whose CommitmentSchemeId disagrees with member_declaration.commitment_scheme_id().
/// Arrange: default CtMerkle512_4kV1 member declaration paired with Blake3Bao1k target_root_form, outboard, expected_root, challenge_request, audit_packet, and verification_secret slots.
/// Act: invoke accept_hashing_forms on each scheme-mismatched Merkle stage or slot configuration.
/// Assert: returns Err(HashingCompositionRefusal::CommitmentSchemeMismatch) naming the exact target (None) or slot (Some(HashingInputSlot)).
#[test]
fn accept_hashing_forms_refuses_commitment_scheme_mismatches_across_merkle_targets_and_slots() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let cases = [
        (
            "commit_merkle_target_root_scheme_mismatch",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: true,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::EncryptedPayload),
                        max_payload_bytes: None,
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: None,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "extract_verified_slice_outboard_scheme_mismatch",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExtractVerifiedSlice {
                    object_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::EncryptedPayload),
                        max_payload_bytes: None,
                    }),
                    outboard: MerkleOutboardForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    slice_range: build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(4_096),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: Some(HashingInputSlot::Outboard),
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "verify_slice_proof_expected_root_scheme_mismatch",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::VerifySliceProof {
                    expected_root: MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    candidate_slice: MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: Some(HashingInputSlot::ExpectedRoot),
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "answer_custody_challenge_request_scheme_mismatch",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AnswerCustodyChallenge {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: None,
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: Some(HashingInputSlot::ChallengeRequest),
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "audit_custody_audit_packet_scheme_mismatch",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::AuditCustodyResponse),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AuditCustodyResponse {
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: Some(HashingInputSlot::AuditPacket),
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "commit_merkle_keyed_verification_secret_scheme_mismatch",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(Default::default()),
                    verification_secret: Some(build_merkle_verification_secret_form(
                        MerkleVerificationSecretFormOverrides {
                            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                            codec_kind: None,
                        },
                    )),
                }),
            }),
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: Some(HashingInputSlot::VerificationSecret),
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let actual = accept_hashing_forms(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected_refusal), "{case_name}");
    }
} // accept_hashing_forms_refuses_commitment_scheme_mismatches_across_merkle_targets_and_slots
