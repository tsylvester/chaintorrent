//! Exhaustive pre-decode [`HashingCompositionRefusal`] classification into member-originated
//! [`Blake3BaoErrorKind`] refusals versus structural [`HashingReceiptSlot`] / [`HashingSlotForm`]
//! receipt-form refusals for [`super`].

use hashing_port::acceptance::HashingCompositionRefusal;
use hashing_port::declaration::{
    HashingBoundedField, HashingByteInputRole, HashingInputForm, HashingInputSlot,
    HashingOperationKind,
};
use hashing_port::error::{HashingReceiptSlot, HashingSlotForm};
use protocol_products::merkle_commitment::{MerkleObjectRole, PlaintextRootDisclosureMode};

use crate::error::{Blake3BaoErrorKind, Blake3BaoExclusionReason};

pub(super) struct ReceiptRefusalTarget {
    pub(super) slot: HashingReceiptSlot,
    pub(super) received_form: HashingSlotForm,
}

pub(super) enum AcceptanceRefusalClassification {
    MemberRefusal(Blake3BaoErrorKind),
    StructuralFormRefusal(ReceiptRefusalTarget),
}

const fn is_output_bounded_field(field: HashingBoundedField) -> bool {
    match field {
        HashingBoundedField::MaxXofOutputBytes
        | HashingBoundedField::MaxSecretXofOutputBytes
        | HashingBoundedField::XofOutputByteLength
        | HashingBoundedField::SecretXofDeclaredBytes => true,
        HashingBoundedField::MaxPublicInputBytes
        | HashingBoundedField::MaxSecretInputBytes
        | HashingBoundedField::MaxSingleUseInputBytes
        | HashingBoundedField::MaxVerifiedSliceBytes
        | HashingBoundedField::MaxDomainTagBytes
        | HashingBoundedField::ByteInputMaxPayloadBytes
        | HashingBoundedField::SliceMaxBytes
        | HashingBoundedField::SecretInputDeclaredBytes
        | HashingBoundedField::SingleUseDeclaredBytes => false,
    }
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

const fn project_structural_refusal_target(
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

pub(super) const fn classify_acceptance_refusal(
    operation: HashingOperationKind,
    input_form: HashingInputForm,
    refusal: HashingCompositionRefusal,
) -> AcceptanceRefusalClassification {
    match refusal {
        HashingCompositionRefusal::SecurityTierMismatch {
            expected_security_tier,
            ..
        } => AcceptanceRefusalClassification::MemberRefusal(
            Blake3BaoErrorKind::UnsupportedSecurityTier {
                requested_tier: expected_security_tier,
            },
        ),
        HashingCompositionRefusal::OptionC1RequiresCtMerkle512 { role, .. } => {
            let reason = match role {
                MerkleObjectRole::ClaimSet => Blake3BaoExclusionReason::ClaimSetObjectRole,
                MerkleObjectRole::Plaintext
                | MerkleObjectRole::Ciphertext
                | MerkleObjectRole::Sidecar => Blake3BaoExclusionReason::PublicPlaintextRoot,
            };
            AcceptanceRefusalClassification::MemberRefusal(Blake3BaoErrorKind::OptionC1Exclusion {
                reason,
            })
        }
        HashingCompositionRefusal::UnacceptedObjectRole {
            role: MerkleObjectRole::ClaimSet,
        } => {
            AcceptanceRefusalClassification::MemberRefusal(Blake3BaoErrorKind::OptionC1Exclusion {
                reason: Blake3BaoExclusionReason::ClaimSetObjectRole,
            })
        }
        HashingCompositionRefusal::UnacceptedDisclosureMode {
            disclosure_mode: PlaintextRootDisclosureMode::Public,
        } => {
            AcceptanceRefusalClassification::MemberRefusal(Blake3BaoErrorKind::OptionC1Exclusion {
                reason: Blake3BaoExclusionReason::PublicPlaintextRoot,
            })
        }
        HashingCompositionRefusal::UnacceptedByteInputRole {
            input_role: HashingByteInputRole::ClaimSetTranscript,
            ..
        } => {
            AcceptanceRefusalClassification::MemberRefusal(Blake3BaoErrorKind::OptionC1Exclusion {
                reason: Blake3BaoExclusionReason::ClaimSetTranscriptInput,
            })
        }
        HashingCompositionRefusal::ConfidentialSourceRequiresSecretOutput { .. } => {
            AcceptanceRefusalClassification::MemberRefusal(
                Blake3BaoErrorKind::ConfidentialSourcePublicOutput,
            )
        }
        HashingCompositionRefusal::MissingVerificationSecretForKeyedPlaintext { .. } => {
            AcceptanceRefusalClassification::MemberRefusal(
                Blake3BaoErrorKind::VerificationSecretPresenceMismatch {
                    expected_present: true,
                    actual_present: false,
                },
            )
        }
        HashingCompositionRefusal::UnexpectedVerificationSecret { .. } => {
            AcceptanceRefusalClassification::MemberRefusal(
                Blake3BaoErrorKind::VerificationSecretPresenceMismatch {
                    expected_present: false,
                    actual_present: true,
                },
            )
        }
        HashingCompositionRefusal::SecretDigestWidthMismatch {
            expected_bytes,
            actual_bytes,
        } => AcceptanceRefusalClassification::MemberRefusal(
            Blake3BaoErrorKind::OutputByteLengthOutOfRange {
                min_bytes: expected_bytes,
                max_bytes: expected_bytes,
                actual_bytes,
            },
        ),
        HashingCompositionRefusal::FormBoundOutOfRange {
            field,
            min_bytes,
            max_bytes,
            actual_bytes,
            ..
        } => {
            if is_output_bounded_field(field) {
                AcceptanceRefusalClassification::MemberRefusal(
                    Blake3BaoErrorKind::OutputByteLengthOutOfRange {
                        min_bytes,
                        max_bytes,
                        actual_bytes,
                    },
                )
            } else if actual_bytes > max_bytes {
                AcceptanceRefusalClassification::MemberRefusal(
                    Blake3BaoErrorKind::InputCeilingExceeded {
                        field,
                        ceiling_bytes: max_bytes,
                        actual_bytes,
                    },
                )
            } else {
                AcceptanceRefusalClassification::StructuralFormRefusal(
                    project_structural_refusal_target(operation, input_form, refusal),
                )
            }
        }
        HashingCompositionRefusal::OperationKindMismatch { .. }
        | HashingCompositionRefusal::CommitmentSchemeMismatch { .. }
        | HashingCompositionRefusal::UnacceptedObjectRole {
            role:
                MerkleObjectRole::Plaintext | MerkleObjectRole::Ciphertext | MerkleObjectRole::Sidecar,
        }
        | HashingCompositionRefusal::UnacceptedDisclosureMode {
            disclosure_mode:
                PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent,
        }
        | HashingCompositionRefusal::UnacceptedCodecKind { .. }
        | HashingCompositionRefusal::UnacceptedByteInputRole {
            input_role:
                HashingByteInputRole::AsServedPlaintext
                | HashingByteInputRole::EncryptedPayload
                | HashingByteInputRole::HeaderSidecar
                | HashingByteInputRole::DomainMessage,
            ..
        }
        | HashingCompositionRefusal::ByteInputRoleMismatch { .. }
        | HashingCompositionRefusal::UnacceptedCustomizationMode { .. }
        | HashingCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
        | HashingCompositionRefusal::SliceRangeExceedsStageLimit { .. }
        | HashingCompositionRefusal::OutboardUnsupportedForRootForm { .. }
        | HashingCompositionRefusal::UnsupportedRootFormForSliceVerification { .. }
        | HashingCompositionRefusal::ExpectedRootSliceMismatch { .. }
        | HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase { .. }
        | HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared { .. }
        | HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput { .. } => {
            AcceptanceRefusalClassification::StructuralFormRefusal(
                project_structural_refusal_target(operation, input_form, refusal),
            )
        }
    }
}
