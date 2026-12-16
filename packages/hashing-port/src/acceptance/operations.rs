//! Shared Merkle capability-slice, byte-input, and verification-secret slot checks and `CommitMerkle` acceptance
//! helper for [`super::accept_hashing_forms`].

use boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, PlaintextRootDisclosureMode, VERIFICATION_SECRET_BYTE_LENGTH,
};

use crate::declaration::{
    HashingBoundedField, HashingByteInputForm, HashingByteInputRole, HashingCrossSlotRelation,
    HashingInputSlot, HashingMemberDeclaration, HashingOutputForm, MAX_HASHING_PUBLIC_INPUT_BYTES,
    MAX_HASHING_SECRET_INPUT_BYTES,
};

use super::interface::{HashingAcceptanceReturn, HashingCompositionRefusal};

pub(super) fn check_merkle_capability_slices(
    decl: &HashingMemberDeclaration,
    slot: Option<HashingInputSlot>,
    role: MerkleObjectRole,
    disclosure_mode: Option<PlaintextRootDisclosureMode>,
    codec_kind: MerkleCodecKind,
) -> Option<HashingCompositionRefusal> {
    if !decl.accepted_object_roles().contains(&role) {
        return Some(HashingCompositionRefusal::UnacceptedObjectRole { role });
    }
    if let Some(mode) = disclosure_mode
        && !decl.accepted_disclosure_modes().contains(&mode)
    {
        return Some(HashingCompositionRefusal::UnacceptedDisclosureMode {
            disclosure_mode: mode,
        });
    }
    if !decl.accepted_codec_kinds().contains(&codec_kind) {
        return Some(HashingCompositionRefusal::UnacceptedCodecKind { slot, codec_kind });
    }
    None
}

pub(super) fn check_byte_input_slot(
    decl: &HashingMemberDeclaration,
    slot: HashingInputSlot,
    byte_form: HashingByteInputForm,
    expected_role: Option<MerkleObjectRole>,
    require_streamable_when_none: bool,
) -> Option<HashingCompositionRefusal> {
    if !decl
        .accepted_byte_input_roles()
        .contains(&byte_form.input_role)
    {
        return Some(HashingCompositionRefusal::UnacceptedByteInputRole {
            slot,
            input_role: byte_form.input_role,
        });
    }
    let max_bytes = decl
        .max_public_input_bytes()
        .min(MAX_HASHING_PUBLIC_INPUT_BYTES);
    match usize::try_from(byte_form.max_payload_bytes) {
        Ok(actual_bytes) if actual_bytes <= max_bytes => (),
        Ok(actual_bytes) => {
            return Some(HashingCompositionRefusal::FormBoundOutOfRange {
                slot: Some(slot),
                field: HashingBoundedField::ByteInputMaxPayloadBytes,
                min_bytes: 0,
                max_bytes,
                actual_bytes,
            });
        }
        Err(_) => {
            return Some(HashingCompositionRefusal::FormBoundOutOfRange {
                slot: Some(slot),
                field: HashingBoundedField::ByteInputMaxPayloadBytes,
                min_bytes: 0,
                max_bytes,
                actual_bytes: usize::MAX,
            });
        }
    }
    if let Some(role) = expected_role {
        let required_input_role = match role {
            MerkleObjectRole::Plaintext => HashingByteInputRole::AsServedPlaintext,
            MerkleObjectRole::Ciphertext => HashingByteInputRole::EncryptedPayload,
            MerkleObjectRole::Sidecar => HashingByteInputRole::HeaderSidecar,
            MerkleObjectRole::ClaimSet => HashingByteInputRole::ClaimSetTranscript,
        };
        if byte_form.input_role != required_input_role {
            return Some(HashingCompositionRefusal::ByteInputRoleMismatch {
                slot,
                expected_object_role: Some(role),
                actual_input_role: byte_form.input_role,
            });
        }
    } else if require_streamable_when_none {
        match byte_form.input_role {
            HashingByteInputRole::AsServedPlaintext
            | HashingByteInputRole::EncryptedPayload
            | HashingByteInputRole::HeaderSidecar => (),
            HashingByteInputRole::ClaimSetTranscript | HashingByteInputRole::DomainMessage => {
                return Some(HashingCompositionRefusal::ByteInputRoleMismatch {
                    slot,
                    expected_object_role: None,
                    actual_input_role: byte_form.input_role,
                });
            }
        }
    }
    None
}

pub(super) fn check_verification_secret_slot(
    decl: &HashingMemberDeclaration,
    is_keyed: bool,
    verification_secret: Option<MerkleVerificationSecretForm>,
) -> Option<HashingCompositionRefusal> {
    if !is_keyed {
        return verification_secret.map(|actual_secret_form| {
            HashingCompositionRefusal::UnexpectedVerificationSecret { actual_secret_form }
        });
    }
    if !decl
        .cross_slot_relations()
        .contains(&HashingCrossSlotRelation::KeyedPlaintextRequiresMatchingVerificationSecret)
    {
        return Some(
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation:
                    HashingCrossSlotRelation::KeyedPlaintextRequiresMatchingVerificationSecret,
            },
        );
    }
    let Some(secret_form) = verification_secret else {
        return Some(
            HashingCompositionRefusal::MissingVerificationSecretForKeyedPlaintext {
                scheme_id: decl.commitment_scheme_id(),
            },
        );
    };
    if secret_form.scheme_id != decl.commitment_scheme_id() {
        return Some(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::VerificationSecret),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id: secret_form.scheme_id,
        });
    }
    if !decl
        .accepted_codec_kinds()
        .contains(&secret_form.codec_kind)
    {
        return Some(HashingCompositionRefusal::UnacceptedCodecKind {
            slot: Some(HashingInputSlot::VerificationSecret),
            codec_kind: secret_form.codec_kind,
        });
    }
    let max_bytes = decl
        .max_secret_input_bytes()
        .min(MAX_HASHING_SECRET_INPUT_BYTES);
    if VERIFICATION_SECRET_BYTE_LENGTH > max_bytes {
        return Some(HashingCompositionRefusal::FormBoundOutOfRange {
            slot: Some(HashingInputSlot::VerificationSecret),
            field: HashingBoundedField::SecretInputDeclaredBytes,
            min_bytes: MIN_SECRET_BYTE_LENGTH,
            max_bytes,
            actual_bytes: VERIFICATION_SECRET_BYTE_LENGTH,
        });
    }
    None
}

pub(super) fn accept_commit_merkle(
    decl: &HashingMemberDeclaration,
    target_root_form: MerkleRootForm,
    emit_outboard: bool,
    payload_bytes: HashingByteInputForm,
    verification_secret: Option<MerkleVerificationSecretForm>,
) -> HashingAcceptanceReturn {
    let requires_option_c1_ct_merkle = match target_root_form {
        MerkleRootForm::PlaintextPublic { .. } | MerkleRootForm::ClaimSet { .. } => true,
        MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. } => false,
    };
    if decl.commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1
        && requires_option_c1_ct_merkle
    {
        return Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
            role: target_root_form.role(),
            disclosure_mode: target_root_form.disclosure_mode(),
            member_scheme_id: decl.commitment_scheme_id(),
        });
    }
    if let Some(actual_scheme_id) = target_root_form.scheme_id()
        && actual_scheme_id != decl.commitment_scheme_id()
    {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: None,
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id,
        });
    }
    let lacks_outboard_form = match target_root_form {
        MerkleRootForm::PlaintextAbsent { .. } | MerkleRootForm::ClaimSet { .. } => true,
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. } => false,
    };
    if emit_outboard && lacks_outboard_form {
        return Err(HashingCompositionRefusal::OutboardUnsupportedForRootForm { target_root_form });
    }
    if let Some(refusal) = check_merkle_capability_slices(
        decl,
        None,
        target_root_form.role(),
        target_root_form.disclosure_mode(),
        target_root_form.codec_kind(),
    ) {
        return Err(refusal);
    }
    if let Some(refusal) = check_byte_input_slot(
        decl,
        HashingInputSlot::PayloadBytes,
        payload_bytes,
        Some(target_root_form.role()),
        false,
    ) {
        return Err(refusal);
    }
    if let Some(refusal) = check_verification_secret_slot(
        decl,
        target_root_form.disclosure_mode() == Some(PlaintextRootDisclosureMode::Keyed),
        verification_secret,
    ) {
        return Err(refusal);
    }

    let outboard = if emit_outboard {
        let outboard_form = match target_root_form {
            MerkleRootForm::PlaintextPublic { codec_kind } => {
                MerkleOutboardForm::PlaintextPublic { codec_kind }
            }
            MerkleRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            } => MerkleOutboardForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            },
            MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind,
            } => MerkleOutboardForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
            MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind,
            } => MerkleOutboardForm::Sidecar {
                scheme_id,
                codec_kind,
            },
            MerkleRootForm::PlaintextAbsent { .. } | MerkleRootForm::ClaimSet { .. } => {
                return Err(HashingCompositionRefusal::OutboardUnsupportedForRootForm {
                    target_root_form,
                });
            }
        };
        Some(outboard_form)
    } else {
        None
    };

    Ok(HashingOutputForm::CommitMerkle {
        root: target_root_form,
        outboard,
    })
}
