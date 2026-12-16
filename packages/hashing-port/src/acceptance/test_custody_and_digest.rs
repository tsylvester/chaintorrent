//! Unit tests proving custody-challenge and custody-audit acceptance and composition refusals for
//! [`super::accept_hashing_forms`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
    MerkleOutboardForm, MerkleVerificationSecretFormOverrides, PlaintextRootDisclosureMode,
    build_merkle_verification_secret_form,
};

use crate::declaration::{
    HashingByteInputFormOverrides, HashingByteInputRole, HashingCrossSlotRelation,
    HashingCustodyAuditOutcomeForm, HashingInputForm, HashingInputSlot,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOutputForm, HashingStagePlanParams,
    build_hashing_byte_input_form, build_hashing_member_declaration,
};

use super::{
    HashingAcceptanceParamsOverrides, HashingAcceptancePayloadOverrides, HashingCompositionRefusal,
    accept_hashing_forms, build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload,
};

/// Covers: IC-05, CR-02, BRANCH-CUSTODY-CHALLENGE-RELATION-OR-PHASE-REFUSAL
/// Contract: accept_hashing_forms requires CustodyChallengeMatchesScheme and enforces Request on ChallengeRequest and AuditPacket on AuditPacket ahead of scheme and codec checks.
/// Arrange: AnswerCustodyChallenge omitting CustodyChallengeMatchesScheme, AnswerCustodyChallenge with AuditPacket on ChallengeRequest, and AuditCustodyResponse with Request on AuditPacket.
/// Act: invoke accept_hashing_forms on all three custody-challenge relation and slot-phase refusal cases.
/// Assert: returns MissingRequiredCrossSlotRelation (CustodyChallengeMatchesScheme) or InvalidCustodyChallengeSlotPhase naming the exact slot and actual_form.
#[test]
fn accept_hashing_forms_refuses_missing_custody_relation_or_invalid_custody_challenge_slot_phase() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let no_custody_relation_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice,
            ])),
            ..Default::default()
        });
    let cases = [
        (
            "missing_custody_challenge_matches_scheme_relation",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(no_custody_relation_decl),
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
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
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation: HashingCrossSlotRelation::CustodyChallengeMatchesScheme,
            },
        ),
        (
            "audit_packet_supplied_on_challenge_request_slot",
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
                    challenge_request: MerkleCustodyChallengeForm::AuditPacket {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase {
                slot: HashingInputSlot::ChallengeRequest,
                actual_form: MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
        (
            "request_supplied_on_audit_packet_slot",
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
                    audit_packet: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase {
                slot: HashingInputSlot::AuditPacket,
                actual_form: MerkleCustodyChallengeForm::Request {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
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
} // accept_hashing_forms_refuses_missing_custody_relation_or_invalid_custody_challenge_slot_phase

/// Covers: IC-05, CR-02, BRANCH-ANSWER-CUSTODY-CHALLENGE-ACCEPTED
/// Contract: accept_hashing_forms inherits CommitmentScheme from ChallengeRequest and pairs it with output_codec_kind into MerkleCustodyChallengeForm::AuditPacket across outboard and outboard-free modes.
/// Arrange: CtMerkle512_4kV1 unkeyed PlaintextPublic outboard, Blake3Bao1k outboard-free keyed AsServedPlaintext, and Blake3Bao1k outboard-free unkeyed EncryptedPayload AnswerCustodyChallenge stages.
/// Act: invoke accept_hashing_forms on all three AnswerCustodyChallenge configurations.
/// Assert: returns Ok(HashingOutputForm::AnswerCustodyChallenge) carrying AuditPacket with the inherited scheme_id and stage output_codec_kind.
#[test]
fn accept_hashing_forms_computes_audit_packet_form_for_keyed_and_unkeyed_answer_custody_challenge()
{
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let blake3_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });
    let cases = [
        (
            "ct_merkle_plaintext_public_with_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::EvmAbi,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AnswerCustodyChallenge {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingOutputForm::AnswerCustodyChallenge {
                audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
        (
            "blake3_keyed_plaintext_without_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl.clone()),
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
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    verification_secret: Some(build_merkle_verification_secret_form(
                        MerkleVerificationSecretFormOverrides {
                            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                            codec_kind: None,
                        },
                    )),
                }),
            }),
            HashingOutputForm::AnswerCustodyChallenge {
                audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
        ),
        (
            "blake3_unkeyed_ciphertext_without_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl),
                stage_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::EvmAbi,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::AnswerCustodyChallenge {
                    object_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::EncryptedPayload),
                        max_payload_bytes: None,
                    }),
                    outboard: None,
                    challenge_request: MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingOutputForm::AnswerCustodyChallenge {
                audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_output) in cases {
        // Act
        let actual = accept_hashing_forms(&deps, params, payload);

        // Assert
        assert_eq!(actual, Ok(expected_output), "{case_name}");
    }
} // accept_hashing_forms_computes_audit_packet_form_for_keyed_and_unkeyed_answer_custody_challenge

/// Covers: IC-05, CR-02, BRANCH-AUDIT-CUSTODY-NO-UNKEYED-ROLE-REFUSAL
/// Contract: accept_hashing_forms refuses unkeyed AuditCustodyResponse when accepted_object_roles admits neither Ciphertext, Sidecar, nor CtMerkle512_4kV1 Public Plaintext.
/// Arrange: Blake3Bao1k Plaintext-only declaration and CtMerkle512_4kV1 {Plaintext, ClaimSet} declaration omitting Public disclosure, paired with unkeyed AuditCustodyResponse.
/// Act: invoke accept_hashing_forms on both declarations without verification_secret.
/// Assert: returns Err(HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared) carrying each member's scheme_id.
#[test]
fn accept_hashing_forms_refuses_unkeyed_audit_custody_response_when_no_unkeyed_role_is_declared() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let blake3_plaintext_only_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            accepted_object_roles: Some(BTreeSet::from([MerkleObjectRole::Plaintext])),
            ..Default::default()
        });
    let ct_no_public_streamable_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_object_roles: Some(BTreeSet::from([
                MerkleObjectRole::Plaintext,
                MerkleObjectRole::ClaimSet,
            ])),
            accepted_disclosure_modes: Some(BTreeSet::from([PlaintextRootDisclosureMode::Keyed])),
            ..Default::default()
        });

    // Act
    let blake3_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(blake3_plaintext_only_decl),
            stage_params: Some(HashingStagePlanParams::AuditCustodyResponse),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::AuditCustodyResponse {
                challenge_request: MerkleCustodyChallengeForm::Request {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: None,
            }),
        }),
    );
    let ct_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(ct_no_public_streamable_decl),
            stage_params: Some(HashingStagePlanParams::AuditCustodyResponse),
        }),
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
    );

    // Assert
    assert_eq!(
        blake3_outcome,
        Err(
            HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        ct_outcome,
        Err(
            HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        )
    );
} // accept_hashing_forms_refuses_unkeyed_audit_custody_response_when_no_unkeyed_role_is_declared

/// Covers: IC-05, CR-02, BRANCH-AUDIT-CUSTODY-RESPONSE-ACCEPTED
/// Contract: accept_hashing_forms inherits CommitmentScheme from ChallengeRequest into HashingCustodyAuditOutcomeForm across unkeyed and Keyed AuditCustodyResponse calls.
/// Arrange: unkeyed CtMerkle512_4kV1 AuditCustodyResponse and Keyed Blake3Bao1k Plaintext-only AuditCustodyResponse with matching verification_secret.
/// Act: invoke accept_hashing_forms on both AuditCustodyResponse configurations.
/// Assert: returns Ok(HashingOutputForm::AuditCustodyResponse) carrying HashingCustodyAuditOutcomeForm for each scheme_id.
#[test]
fn accept_hashing_forms_computes_custody_audit_outcome_form_for_unkeyed_and_keyed_audit_custody_response()
 {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let blake3_plaintext_only_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            accepted_object_roles: Some(BTreeSet::from([MerkleObjectRole::Plaintext])),
            ..Default::default()
        });

    // Act
    let unkeyed_ct = accept_hashing_forms(
        &deps,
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
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                verification_secret: None,
            }),
        }),
    );
    let keyed_blake3 = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(blake3_plaintext_only_decl),
            stage_params: Some(HashingStagePlanParams::AuditCustodyResponse),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::AuditCustodyResponse {
                challenge_request: MerkleCustodyChallengeForm::Request {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: Some(build_merkle_verification_secret_form(
                    MerkleVerificationSecretFormOverrides {
                        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                        codec_kind: Some(MerkleCodecKind::EvmAbi),
                    },
                )),
            }),
        }),
    );

    // Assert
    assert_eq!(
        unkeyed_ct,
        Ok(HashingOutputForm::AuditCustodyResponse {
            outcome: HashingCustodyAuditOutcomeForm {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        })
    );
    assert_eq!(
        keyed_blake3,
        Ok(HashingOutputForm::AuditCustodyResponse {
            outcome: HashingCustodyAuditOutcomeForm {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        })
    );
} // accept_hashing_forms_computes_custody_audit_outcome_form_for_unkeyed_and_keyed_audit_custody_response
