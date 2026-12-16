//! Custody-challenge (`AnswerCustodyChallenge` and `AuditCustodyResponse`) acceptance helpers for
//! [`super::accept_hashing_forms`].

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
    MerkleOutboardForm, MerkleVerificationSecretForm, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    HashingByteInputForm, HashingByteInputRole, HashingCrossSlotRelation,
    HashingCustodyAuditOutcomeForm, HashingInputSlot, HashingMemberDeclaration, HashingOutputForm,
};

use super::interface::{HashingAcceptanceReturn, HashingCompositionRefusal};
use super::operations::{
    check_byte_input_slot, check_merkle_capability_slices, check_verification_secret_slot,
};

pub(super) fn accept_answer_custody_challenge(
    decl: &HashingMemberDeclaration,
    output_codec_kind: MerkleCodecKind,
    object_bytes: HashingByteInputForm,
    outboard: Option<MerkleOutboardForm>,
    challenge_request: MerkleCustodyChallengeForm,
    verification_secret: Option<MerkleVerificationSecretForm>,
) -> HashingAcceptanceReturn {
    if !decl
        .cross_slot_relations()
        .contains(&HashingCrossSlotRelation::CustodyChallengeMatchesScheme)
    {
        return Err(
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation: HashingCrossSlotRelation::CustodyChallengeMatchesScheme,
            },
        );
    }
    if challenge_request.is_audit_packet() {
        return Err(
            HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase {
                slot: HashingInputSlot::ChallengeRequest,
                actual_form: challenge_request,
            },
        );
    }
    if let Some(outboard_form) = outboard
        && decl.commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1
    {
        match outboard_form {
            MerkleOutboardForm::PlaintextPublic { .. } => {
                return Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                    role: outboard_form.role(),
                    disclosure_mode: outboard_form.disclosure_mode(),
                    member_scheme_id: decl.commitment_scheme_id(),
                });
            }
            MerkleOutboardForm::PlaintextKeyed { .. }
            | MerkleOutboardForm::Ciphertext { .. }
            | MerkleOutboardForm::Sidecar { .. } => (),
        }
    }
    if challenge_request.scheme_id() != decl.commitment_scheme_id() {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::ChallengeRequest),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id: challenge_request.scheme_id(),
        });
    }
    if let Some(outboard_form) = outboard
        && outboard_form.scheme_id() != decl.commitment_scheme_id()
    {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::Outboard),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id: outboard_form.scheme_id(),
        });
    }
    if !decl
        .accepted_codec_kinds()
        .contains(&challenge_request.codec_kind())
    {
        return Err(HashingCompositionRefusal::UnacceptedCodecKind {
            slot: Some(HashingInputSlot::ChallengeRequest),
            codec_kind: challenge_request.codec_kind(),
        });
    }
    if !decl.accepted_codec_kinds().contains(&output_codec_kind) {
        return Err(HashingCompositionRefusal::UnacceptedCodecKind {
            slot: None,
            codec_kind: output_codec_kind,
        });
    }

    let is_keyed = if let Some(outboard_form) = outboard {
        if let Some(refusal) = check_merkle_capability_slices(
            decl,
            Some(HashingInputSlot::Outboard),
            outboard_form.role(),
            outboard_form.disclosure_mode(),
            outboard_form.codec_kind(),
        ) {
            return Err(refusal);
        }
        if let Some(refusal) = check_byte_input_slot(
            decl,
            HashingInputSlot::ObjectBytes,
            object_bytes,
            Some(outboard_form.role()),
            false,
        ) {
            return Err(refusal);
        }
        outboard_form.disclosure_mode() == Some(PlaintextRootDisclosureMode::Keyed)
    } else {
        if let Some(refusal) = check_byte_input_slot(
            decl,
            HashingInputSlot::ObjectBytes,
            object_bytes,
            None,
            true,
        ) {
            return Err(refusal);
        }
        let (role, disclosure_mode) = match object_bytes.input_role {
            HashingByteInputRole::AsServedPlaintext => {
                let mode = if verification_secret.is_some() {
                    PlaintextRootDisclosureMode::Keyed
                } else {
                    PlaintextRootDisclosureMode::Public
                };
                (MerkleObjectRole::Plaintext, Some(mode))
            }
            HashingByteInputRole::EncryptedPayload => (MerkleObjectRole::Ciphertext, None),
            HashingByteInputRole::HeaderSidecar => (MerkleObjectRole::Sidecar, None),
            HashingByteInputRole::ClaimSetTranscript | HashingByteInputRole::DomainMessage => {
                return Err(HashingCompositionRefusal::ByteInputRoleMismatch {
                    slot: HashingInputSlot::ObjectBytes,
                    expected_object_role: None,
                    actual_input_role: object_bytes.input_role,
                });
            }
        };
        if disclosure_mode == Some(PlaintextRootDisclosureMode::Public)
            && decl.commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1
        {
            return Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role,
                disclosure_mode,
                member_scheme_id: decl.commitment_scheme_id(),
            });
        }
        if !decl.accepted_object_roles().contains(&role) {
            return Err(HashingCompositionRefusal::UnacceptedObjectRole { role });
        }
        if let Some(mode) = disclosure_mode
            && !decl.accepted_disclosure_modes().contains(&mode)
        {
            return Err(HashingCompositionRefusal::UnacceptedDisclosureMode {
                disclosure_mode: mode,
            });
        }
        disclosure_mode == Some(PlaintextRootDisclosureMode::Keyed)
    };

    if let Some(refusal) = check_verification_secret_slot(decl, is_keyed, verification_secret) {
        return Err(refusal);
    }

    Ok(HashingOutputForm::AnswerCustodyChallenge {
        audit_packet: MerkleCustodyChallengeForm::AuditPacket {
            scheme_id: challenge_request.scheme_id(),
            codec_kind: output_codec_kind,
        },
    })
}

pub(super) fn accept_audit_custody_response(
    decl: &HashingMemberDeclaration,
    challenge_request: MerkleCustodyChallengeForm,
    audit_packet: MerkleCustodyChallengeForm,
    verification_secret: Option<MerkleVerificationSecretForm>,
) -> HashingAcceptanceReturn {
    if !decl
        .cross_slot_relations()
        .contains(&HashingCrossSlotRelation::CustodyChallengeMatchesScheme)
    {
        return Err(
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation: HashingCrossSlotRelation::CustodyChallengeMatchesScheme,
            },
        );
    }
    if challenge_request.is_audit_packet() {
        return Err(
            HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase {
                slot: HashingInputSlot::ChallengeRequest,
                actual_form: challenge_request,
            },
        );
    }
    if !audit_packet.is_audit_packet() {
        return Err(
            HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase {
                slot: HashingInputSlot::AuditPacket,
                actual_form: audit_packet,
            },
        );
    }
    if challenge_request.scheme_id() != decl.commitment_scheme_id() {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::ChallengeRequest),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id: challenge_request.scheme_id(),
        });
    }
    if audit_packet.scheme_id() != decl.commitment_scheme_id() {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::AuditPacket),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id: audit_packet.scheme_id(),
        });
    }
    if !decl
        .accepted_codec_kinds()
        .contains(&challenge_request.codec_kind())
    {
        return Err(HashingCompositionRefusal::UnacceptedCodecKind {
            slot: Some(HashingInputSlot::ChallengeRequest),
            codec_kind: challenge_request.codec_kind(),
        });
    }
    if !decl
        .accepted_codec_kinds()
        .contains(&audit_packet.codec_kind())
    {
        return Err(HashingCompositionRefusal::UnacceptedCodecKind {
            slot: Some(HashingInputSlot::AuditPacket),
            codec_kind: audit_packet.codec_kind(),
        });
    }

    if verification_secret.is_some() {
        if !decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::Plaintext)
        {
            return Err(HashingCompositionRefusal::UnacceptedObjectRole {
                role: MerkleObjectRole::Plaintext,
            });
        }
        if !decl
            .accepted_disclosure_modes()
            .contains(&PlaintextRootDisclosureMode::Keyed)
        {
            return Err(HashingCompositionRefusal::UnacceptedDisclosureMode {
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            });
        }
        if let Some(refusal) = check_verification_secret_slot(decl, true, verification_secret) {
            return Err(refusal);
        }
    } else {
        let admits_unkeyed_role = decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::Ciphertext)
            || decl
                .accepted_object_roles()
                .contains(&MerkleObjectRole::Sidecar)
            || (decl
                .accepted_object_roles()
                .contains(&MerkleObjectRole::Plaintext)
                && decl.commitment_scheme_id() == CommitmentSchemeId::CtMerkle512_4kV1
                && decl
                    .accepted_disclosure_modes()
                    .contains(&PlaintextRootDisclosureMode::Public));
        if !admits_unkeyed_role {
            return Err(
                HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared {
                    scheme_id: decl.commitment_scheme_id(),
                },
            );
        }
    }

    Ok(HashingOutputForm::AuditCustodyResponse {
        outcome: HashingCustodyAuditOutcomeForm {
            scheme_id: challenge_request.scheme_id(),
        },
    })
}
