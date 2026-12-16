//! Unit tests proving Merkle capability-slice, byte-input, and verification-secret slot refusals for
//! [`super::accept_hashing_forms`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
    MerkleRootForm, MerkleVerificationSecretForm, MerkleVerificationSecretFormOverrides,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode, VERIFICATION_SECRET_BYTE_LENGTH,
    build_merkle_verification_secret_form,
};

use crate::declaration::{
    HashingBoundedField, HashingByteInputFormOverrides, HashingByteInputRole,
    HashingCrossSlotRelation, HashingInputForm, HashingInputSlot,
    HashingMemberDeclarationConstructorParamsOverrides, HashingStagePlanParams,
    build_hashing_byte_input_form, build_hashing_member_declaration,
};

use super::{
    HashingAcceptanceParamsOverrides, HashingAcceptancePayloadOverrides, HashingCompositionRefusal,
    accept_hashing_forms, build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload,
};

/// Covers: IC-05, CR-02, BRANCH-MERKLE-ROLE-DISCLOSURE-OR-CODEC-REFUSAL
/// Contract: accept_hashing_forms refuses Merkle stages and slots whose required MerkleObjectRole, PlaintextRootDisclosureMode, or MerkleCodecKind lies outside member_declaration capability slices.
/// Arrange: member declarations restricting accepted_object_roles, accepted_disclosure_modes, or accepted_codec_kinds across CommitMerkle, VerifySliceProof, and AnswerCustodyChallenge.
/// Act: invoke accept_hashing_forms on each capability-slice violation case.
/// Assert: returns UnacceptedObjectRole, UnacceptedDisclosureMode, or UnacceptedCodecKind with slot None for stage targets and Some(slot) for input slots.
#[test]
fn accept_hashing_forms_refuses_unaccepted_merkle_object_roles_disclosure_modes_and_codec_kinds() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let no_sidecar_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_object_roles: Some(BTreeSet::from([MerkleObjectRole::Plaintext])),
            ..Default::default()
        });
    let no_absent_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_disclosure_modes: Some(BTreeSet::from([PlaintextRootDisclosureMode::Public])),
            ..Default::default()
        });
    let field_frame_only_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_codec_kinds: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
            ..Default::default()
        });
    let cases = [
        (
            "unaccepted_sidecar_object_role",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(no_sidecar_decl),
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::HeaderSidecar),
                        max_payload_bytes: None,
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::UnacceptedObjectRole {
                role: MerkleObjectRole::Sidecar,
            },
        ),
        (
            "unaccepted_absent_disclosure_mode",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(no_absent_decl),
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextAbsent {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                }),
            }),
            build_hashing_acceptance_payload(Default::default()),
            HashingCompositionRefusal::UnacceptedDisclosureMode {
                disclosure_mode: PlaintextRootDisclosureMode::Absent,
            },
        ),
        (
            "unaccepted_stage_target_codec_kind",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(field_frame_only_decl.clone()),
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::EvmAbi,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AnswerCustodyChallenge {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: None,
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::UnacceptedCodecKind {
                slot: None,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        (
            "unaccepted_candidate_slice_slot_codec_kind",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(field_frame_only_decl),
                stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::VerifySliceProof {
                    expected_root: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::UnacceptedCodecKind {
                slot: Some(HashingInputSlot::CandidateSlice),
                codec_kind: MerkleCodecKind::EvmAbi,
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
} // accept_hashing_forms_refuses_unaccepted_merkle_object_roles_disclosure_modes_and_codec_kinds

/// Covers: IC-05, BRANCH-BYTE-INPUT-SLOT-REFUSAL
/// Contract: accept_hashing_forms checks accepted_byte_input_roles first, max_payload_bytes ceiling second, and Merkle object-role or streamable custody alignment third.
/// Arrange: member declarations restricting accepted_byte_input_roles or max_public_input_bytes, and CommitMerkle / AnswerCustodyChallenge inputs with mismatched or non-streamable byte roles.
/// Act: invoke accept_hashing_forms on each byte-input slot refusal case.
/// Assert: returns UnacceptedByteInputRole, FormBoundOutOfRange (ByteInputMaxPayloadBytes), or ByteInputRoleMismatch (Some(expected_role) or None).
#[test]
fn accept_hashing_forms_refuses_byte_input_slot_unaccepted_role_payload_bound_and_role_mismatch() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let plaintext_only_bytes_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_byte_input_roles: Some(BTreeSet::from([
                HashingByteInputRole::AsServedPlaintext,
            ])),
            ..Default::default()
        });
    let capped_public_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_public_input_bytes: Some(2_048),
            ..Default::default()
        });
    let cases = [
        (
            "unaccepted_byte_input_role_on_payload_bytes",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(plaintext_only_bytes_decl),
                stage_params: None,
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
            HashingCompositionRefusal::UnacceptedByteInputRole {
                slot: HashingInputSlot::PayloadBytes,
                input_role: HashingByteInputRole::EncryptedPayload,
            },
        ),
        (
            "payload_bytes_exceeds_member_public_input_ceiling",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_public_decl),
                stage_params: None,
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::AsServedPlaintext),
                        max_payload_bytes: Some(4_096),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: Some(HashingInputSlot::PayloadBytes),
                field: HashingBoundedField::ByteInputMaxPayloadBytes,
                min_bytes: 0,
                max_bytes: 2_048,
                actual_bytes: 4_096,
            },
        ),
        (
            "commit_merkle_plaintext_rejects_encrypted_payload_role",
            build_hashing_acceptance_params(Default::default()),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::EncryptedPayload),
                        max_payload_bytes: None,
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::ByteInputRoleMismatch {
                slot: HashingInputSlot::PayloadBytes,
                expected_object_role: Some(MerkleObjectRole::Plaintext),
                actual_input_role: HashingByteInputRole::EncryptedPayload,
            },
        ),
        (
            "answer_custody_without_outboard_rejects_non_streamable_claim_set_transcript",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AnswerCustodyChallenge {
                    object_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::ClaimSetTranscript),
                        max_payload_bytes: None,
                    }),
                    outboard: None,
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::ByteInputRoleMismatch {
                slot: HashingInputSlot::ObjectBytes,
                expected_object_role: None,
                actual_input_role: HashingByteInputRole::ClaimSetTranscript,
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
} // accept_hashing_forms_refuses_byte_input_slot_unaccepted_role_payload_bound_and_role_mismatch

/// Covers: IC-05, CR-02, BRANCH-VERIFICATION-SECRET-SLOT-REFUSAL
/// Contract: accept_hashing_forms refuses unexpected verification secrets on non-Keyed operations and enforces relation, presence, and 32-byte secret ceiling on Keyed plaintext operations.
/// Arrange: unkeyed CommitMerkle supplied Some(secret_form), and Keyed CommitMerkle omitting KeyedPlaintextRequiresMatchingVerificationSecret, omitting verification_secret, or declaring max_secret_input_bytes = 16.
/// Act: invoke accept_hashing_forms across all four verification_secret refusal cases.
/// Assert: returns UnexpectedVerificationSecret, MissingRequiredCrossSlotRelation, MissingVerificationSecretForKeyedPlaintext, or FormBoundOutOfRange (SecretInputDeclaredBytes).
#[test]
fn accept_hashing_forms_refuses_unexpected_missing_or_out_of_bound_verification_secret_slots() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let keyed_stage = HashingStagePlanParams::CommitMerkle {
        target_root_form: MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        emit_outboard: false,
    };
    let no_keyed_relation_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice,
            ])),
            ..Default::default()
        });
    let small_secret_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_secret_input_bytes: Some(16),
            ..Default::default()
        });
    let cases = [
        (
            "unexpected_verification_secret_on_public_plaintext",
            build_hashing_acceptance_params(Default::default()),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(Default::default()),
                    verification_secret: Some(build_merkle_verification_secret_form(
                        MerkleVerificationSecretFormOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            codec_kind: Some(MerkleCodecKind::EvmAbi),
                        },
                    )),
                }),
            }),
            HashingCompositionRefusal::UnexpectedVerificationSecret {
                actual_secret_form: MerkleVerificationSecretForm {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
        (
            "keyed_plaintext_missing_cross_slot_relation",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(no_keyed_relation_decl),
                stage_params: Some(keyed_stage.clone()),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(Default::default()),
                    verification_secret: Some(build_merkle_verification_secret_form(
                        MerkleVerificationSecretFormOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            codec_kind: None,
                        },
                    )),
                }),
            }),
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation:
                    HashingCrossSlotRelation::KeyedPlaintextRequiresMatchingVerificationSecret,
            },
        ),
        (
            "keyed_plaintext_missing_verification_secret",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(keyed_stage.clone()),
            }),
            build_hashing_acceptance_payload(Default::default()),
            HashingCompositionRefusal::MissingVerificationSecretForKeyedPlaintext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "keyed_plaintext_secret_ceiling_below_32_bytes",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(small_secret_decl),
                stage_params: Some(keyed_stage),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::CommitMerkle {
                    payload_bytes: build_hashing_byte_input_form(Default::default()),
                    verification_secret: Some(build_merkle_verification_secret_form(
                        MerkleVerificationSecretFormOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            codec_kind: None,
                        },
                    )),
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: Some(HashingInputSlot::VerificationSecret),
                field: HashingBoundedField::SecretInputDeclaredBytes,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: 16,
                actual_bytes: VERIFICATION_SECRET_BYTE_LENGTH,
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
} // accept_hashing_forms_refuses_unexpected_missing_or_out_of_bound_verification_secret_slots
