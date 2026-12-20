//! Exhaustive pre-decode [`HashingCompositionRefusal`] slot and form projection onto [`HashingReceiptSlot`] and
//! [`HashingSlotForm`] for [`super::CtMerkleHashingConcrete`].

use hashing_port::acceptance::HashingCompositionRefusal;
use hashing_port::declaration::{HashingInputForm, HashingInputSlot, HashingOperationKind};
use hashing_port::error::{HashingReceiptSlot, HashingSlotForm};

pub(super) struct ReceiptRefusalTarget {
    pub(super) slot: HashingReceiptSlot,
    pub(super) received_form: HashingSlotForm,
}

const fn present_input_slot_form(
    input_form: HashingInputForm,
    slot: HashingInputSlot,
) -> Option<HashingSlotForm> {
    match input_form {
        HashingInputForm::CommitMerkle {
            payload_bytes,
            verification_secret,
        } => match slot {
            HashingInputSlot::PayloadBytes => Some(HashingSlotForm::ByteInput(payload_bytes)),
            HashingInputSlot::VerificationSecret => match verification_secret {
                Some(form) => Some(HashingSlotForm::VerificationSecret(form)),
                None => None,
            },
            HashingInputSlot::ObjectBytes
            | HashingInputSlot::Outboard
            | HashingInputSlot::SliceRange
            | HashingInputSlot::ExpectedRoot
            | HashingInputSlot::CandidateSlice
            | HashingInputSlot::ChallengeRequest
            | HashingInputSlot::AuditPacket
            | HashingInputSlot::PublicPrefix
            | HashingInputSlot::DigestSource => None,
        },
        HashingInputForm::ExtractVerifiedSlice {
            object_bytes,
            outboard,
            slice_range,
            verification_secret,
        } => match slot {
            HashingInputSlot::ObjectBytes => Some(HashingSlotForm::ByteInput(object_bytes)),
            HashingInputSlot::Outboard => Some(HashingSlotForm::MerkleOutboard(outboard)),
            HashingInputSlot::SliceRange => Some(HashingSlotForm::SliceRange(slice_range)),
            HashingInputSlot::VerificationSecret => match verification_secret {
                Some(form) => Some(HashingSlotForm::VerificationSecret(form)),
                None => None,
            },
            HashingInputSlot::PayloadBytes
            | HashingInputSlot::ExpectedRoot
            | HashingInputSlot::CandidateSlice
            | HashingInputSlot::ChallengeRequest
            | HashingInputSlot::AuditPacket
            | HashingInputSlot::PublicPrefix
            | HashingInputSlot::DigestSource => None,
        },
        HashingInputForm::VerifySliceProof {
            expected_root,
            candidate_slice,
            verification_secret,
        } => match slot {
            HashingInputSlot::ExpectedRoot => Some(HashingSlotForm::MerkleRoot(expected_root)),
            HashingInputSlot::CandidateSlice => {
                Some(HashingSlotForm::MerkleVerifiedSlice(candidate_slice))
            }
            HashingInputSlot::VerificationSecret => match verification_secret {
                Some(form) => Some(HashingSlotForm::VerificationSecret(form)),
                None => None,
            },
            HashingInputSlot::PayloadBytes
            | HashingInputSlot::ObjectBytes
            | HashingInputSlot::Outboard
            | HashingInputSlot::SliceRange
            | HashingInputSlot::ChallengeRequest
            | HashingInputSlot::AuditPacket
            | HashingInputSlot::PublicPrefix
            | HashingInputSlot::DigestSource => None,
        },
        HashingInputForm::AnswerCustodyChallenge {
            object_bytes,
            outboard,
            challenge_request,
            verification_secret,
        } => match slot {
            HashingInputSlot::ObjectBytes => Some(HashingSlotForm::ByteInput(object_bytes)),
            HashingInputSlot::Outboard => match outboard {
                Some(form) => Some(HashingSlotForm::MerkleOutboard(form)),
                None => None,
            },
            HashingInputSlot::ChallengeRequest => {
                Some(HashingSlotForm::MerkleCustodyChallenge(challenge_request))
            }
            HashingInputSlot::VerificationSecret => match verification_secret {
                Some(form) => Some(HashingSlotForm::VerificationSecret(form)),
                None => None,
            },
            HashingInputSlot::PayloadBytes
            | HashingInputSlot::SliceRange
            | HashingInputSlot::ExpectedRoot
            | HashingInputSlot::CandidateSlice
            | HashingInputSlot::AuditPacket
            | HashingInputSlot::PublicPrefix
            | HashingInputSlot::DigestSource => None,
        },
        HashingInputForm::AuditCustodyResponse {
            challenge_request,
            audit_packet,
            verification_secret,
        } => match slot {
            HashingInputSlot::ChallengeRequest => {
                Some(HashingSlotForm::MerkleCustodyChallenge(challenge_request))
            }
            HashingInputSlot::AuditPacket => {
                Some(HashingSlotForm::MerkleCustodyChallenge(audit_packet))
            }
            HashingInputSlot::VerificationSecret => match verification_secret {
                Some(form) => Some(HashingSlotForm::VerificationSecret(form)),
                None => None,
            },
            HashingInputSlot::PayloadBytes
            | HashingInputSlot::ObjectBytes
            | HashingInputSlot::Outboard
            | HashingInputSlot::SliceRange
            | HashingInputSlot::ExpectedRoot
            | HashingInputSlot::CandidateSlice
            | HashingInputSlot::PublicPrefix
            | HashingInputSlot::DigestSource => None,
        },
        HashingInputForm::DigestBytes64 {
            public_prefix,
            source,
        }
        | HashingInputForm::ExpandXof {
            public_prefix,
            source,
        } => match slot {
            HashingInputSlot::PublicPrefix => match public_prefix {
                Some(form) => Some(HashingSlotForm::ByteInput(form)),
                None => None,
            },
            HashingInputSlot::DigestSource => Some(HashingSlotForm::DigestSource(source)),
            HashingInputSlot::PayloadBytes
            | HashingInputSlot::ObjectBytes
            | HashingInputSlot::VerificationSecret
            | HashingInputSlot::Outboard
            | HashingInputSlot::SliceRange
            | HashingInputSlot::ExpectedRoot
            | HashingInputSlot::CandidateSlice
            | HashingInputSlot::ChallengeRequest
            | HashingInputSlot::AuditPacket => None,
        },
    }
}

pub(super) const fn project_composition_refusal_target(
    operation: HashingOperationKind,
    input_form: HashingInputForm,
    refusal: HashingCompositionRefusal,
) -> ReceiptRefusalTarget {
    let candidate_slot = match refusal {
        HashingCompositionRefusal::CommitmentSchemeMismatch { slot, .. }
        | HashingCompositionRefusal::UnacceptedCodecKind { slot, .. }
        | HashingCompositionRefusal::FormBoundOutOfRange { slot, .. } => slot,
        HashingCompositionRefusal::UnacceptedByteInputRole { slot, .. }
        | HashingCompositionRefusal::ByteInputRoleMismatch { slot, .. }
        | HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase { slot, .. } => Some(slot),
        HashingCompositionRefusal::SliceRangeExceedsStageLimit { .. } => {
            Some(HashingInputSlot::SliceRange)
        }
        HashingCompositionRefusal::UnsupportedRootFormForSliceVerification { .. } => {
            Some(HashingInputSlot::ExpectedRoot)
        }
        HashingCompositionRefusal::UnexpectedVerificationSecret { .. } => {
            Some(HashingInputSlot::VerificationSecret)
        }
        HashingCompositionRefusal::ExpectedRootSliceMismatch { .. } => {
            Some(HashingInputSlot::CandidateSlice)
        }
        HashingCompositionRefusal::OperationKindMismatch { .. }
        | HashingCompositionRefusal::OptionC1RequiresCtMerkle512 { .. }
        | HashingCompositionRefusal::SecurityTierMismatch { .. }
        | HashingCompositionRefusal::UnacceptedObjectRole { .. }
        | HashingCompositionRefusal::UnacceptedDisclosureMode { .. }
        | HashingCompositionRefusal::UnacceptedCustomizationMode { .. }
        | HashingCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
        | HashingCompositionRefusal::OutboardUnsupportedForRootForm { .. }
        | HashingCompositionRefusal::MissingVerificationSecretForKeyedPlaintext { .. }
        | HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared { .. }
        | HashingCompositionRefusal::ConfidentialSourceRequiresSecretOutput { .. }
        | HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput { .. }
        | HashingCompositionRefusal::SecretDigestWidthMismatch { .. } => None,
    };

    if let Some(slot) = candidate_slot
        && let Some(received_form) = present_input_slot_form(input_form, slot)
    {
        return ReceiptRefusalTarget {
            slot: HashingReceiptSlot::InputSlot(slot),
            received_form,
        };
    }

    ReceiptRefusalTarget {
        slot: HashingReceiptSlot::StageInputEnvelope(operation),
        received_form: HashingSlotForm::StageInput(input_form),
    }
}
