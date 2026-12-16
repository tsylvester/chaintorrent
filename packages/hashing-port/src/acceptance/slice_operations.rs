//! Verified-slice (`ExtractVerifiedSlice` and `VerifySliceProof`) acceptance helpers for
//! [`super::accept_hashing_forms`].

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    HashingBoundedField, HashingByteInputForm, HashingCrossSlotRelation, HashingInputSlot,
    HashingMemberDeclaration, HashingOutputForm, HashingSliceRangeForm, HashingVerifiedBytesForm,
};

use super::interface::{HashingAcceptanceReturn, HashingCompositionRefusal};
use super::operations::{
    check_byte_input_slot, check_merkle_capability_slices, check_verification_secret_slot,
};

fn check_slice_max_bytes(
    decl: &HashingMemberDeclaration,
    slot: Option<HashingInputSlot>,
    max_slice_bytes: u32,
) -> Option<HashingCompositionRefusal> {
    let max_bytes = decl
        .max_verified_slice_bytes()
        .min(MAX_VERIFIED_SLICE_BYTES);
    match usize::try_from(max_slice_bytes) {
        Ok(actual_bytes) if actual_bytes <= max_bytes => None,
        Ok(actual_bytes) => Some(HashingCompositionRefusal::FormBoundOutOfRange {
            slot,
            field: HashingBoundedField::SliceMaxBytes,
            min_bytes: 0,
            max_bytes,
            actual_bytes,
        }),
        Err(_) => Some(HashingCompositionRefusal::FormBoundOutOfRange {
            slot,
            field: HashingBoundedField::SliceMaxBytes,
            min_bytes: 0,
            max_bytes,
            actual_bytes: usize::MAX,
        }),
    }
}

pub(super) fn accept_extract_verified_slice(
    decl: &HashingMemberDeclaration,
    max_slice_bytes: u32,
    object_bytes: HashingByteInputForm,
    outboard: MerkleOutboardForm,
    slice_range: HashingSliceRangeForm,
    verification_secret: Option<MerkleVerificationSecretForm>,
) -> HashingAcceptanceReturn {
    if let Some(refusal) = check_slice_max_bytes(decl, None, max_slice_bytes) {
        return Err(refusal);
    }
    if let Some(refusal) = check_slice_max_bytes(
        decl,
        Some(HashingInputSlot::SliceRange),
        slice_range.max_slice_bytes,
    ) {
        return Err(refusal);
    }
    if slice_range.max_slice_bytes > max_slice_bytes {
        return Err(HashingCompositionRefusal::SliceRangeExceedsStageLimit {
            stage_max_slice_bytes: max_slice_bytes,
            range_max_slice_bytes: slice_range.max_slice_bytes,
        });
    }
    let outboard_requires_option_c1 = match outboard {
        MerkleOutboardForm::PlaintextPublic { .. } => true,
        MerkleOutboardForm::PlaintextKeyed { .. }
        | MerkleOutboardForm::Ciphertext { .. }
        | MerkleOutboardForm::Sidecar { .. } => false,
    };
    if decl.commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1
        && outboard_requires_option_c1
    {
        return Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
            role: outboard.role(),
            disclosure_mode: outboard.disclosure_mode(),
            member_scheme_id: decl.commitment_scheme_id(),
        });
    }
    if outboard.scheme_id() != decl.commitment_scheme_id() {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::Outboard),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id: outboard.scheme_id(),
        });
    }
    if let Some(refusal) = check_merkle_capability_slices(
        decl,
        Some(HashingInputSlot::Outboard),
        outboard.role(),
        outboard.disclosure_mode(),
        outboard.codec_kind(),
    ) {
        return Err(refusal);
    }
    if let Some(refusal) = check_byte_input_slot(
        decl,
        HashingInputSlot::ObjectBytes,
        object_bytes,
        Some(outboard.role()),
        false,
    ) {
        return Err(refusal);
    }
    if let Some(refusal) = check_verification_secret_slot(
        decl,
        outboard.disclosure_mode() == Some(PlaintextRootDisclosureMode::Keyed),
        verification_secret,
    ) {
        return Err(refusal);
    }

    let verified_slice = match outboard {
        MerkleOutboardForm::PlaintextPublic { codec_kind } => {
            MerkleVerifiedSliceForm::PlaintextPublic { codec_kind }
        }
        MerkleOutboardForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => MerkleVerifiedSliceForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        },
        MerkleOutboardForm::Ciphertext {
            scheme_id,
            codec_kind,
        } => MerkleVerifiedSliceForm::Ciphertext {
            scheme_id,
            codec_kind,
        },
        MerkleOutboardForm::Sidecar {
            scheme_id,
            codec_kind,
        } => MerkleVerifiedSliceForm::Sidecar {
            scheme_id,
            codec_kind,
        },
    };

    Ok(HashingOutputForm::ExtractVerifiedSlice { verified_slice })
}

pub(super) fn accept_verify_slice_proof(
    decl: &HashingMemberDeclaration,
    max_slice_bytes: u32,
    expected_root: MerkleRootForm,
    candidate_slice: MerkleVerifiedSliceForm,
    verification_secret: Option<MerkleVerificationSecretForm>,
) -> HashingAcceptanceReturn {
    if let Some(refusal) = check_slice_max_bytes(decl, None, max_slice_bytes) {
        return Err(refusal);
    }
    match expected_root {
        MerkleRootForm::PlaintextAbsent { .. } | MerkleRootForm::ClaimSet { .. } => {
            return Err(
                HashingCompositionRefusal::UnsupportedRootFormForSliceVerification {
                    expected_root_form: expected_root,
                },
            );
        }
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. } => (),
    }
    if decl.commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
        match expected_root {
            MerkleRootForm::PlaintextPublic { .. } => {
                return Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                    role: expected_root.role(),
                    disclosure_mode: expected_root.disclosure_mode(),
                    member_scheme_id: decl.commitment_scheme_id(),
                });
            }
            MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. } => (),
        }
        match candidate_slice {
            MerkleVerifiedSliceForm::PlaintextPublic { .. } => {
                return Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                    role: candidate_slice.role(),
                    disclosure_mode: candidate_slice.disclosure_mode(),
                    member_scheme_id: decl.commitment_scheme_id(),
                });
            }
            MerkleVerifiedSliceForm::PlaintextKeyed { .. }
            | MerkleVerifiedSliceForm::Ciphertext { .. }
            | MerkleVerifiedSliceForm::Sidecar { .. } => (),
        }
    }
    if !decl
        .cross_slot_relations()
        .contains(&HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice)
    {
        return Err(
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation: HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice,
            },
        );
    }
    if (
        expected_root.role(),
        expected_root.scheme_id(),
        expected_root.disclosure_mode(),
    ) != (
        candidate_slice.role(),
        Some(candidate_slice.scheme_id()),
        candidate_slice.disclosure_mode(),
    ) {
        return Err(HashingCompositionRefusal::ExpectedRootSliceMismatch {
            expected_root_form: expected_root,
            candidate_slice_form: candidate_slice,
        });
    }
    if let Some(actual_scheme_id) = expected_root.scheme_id()
        && actual_scheme_id != decl.commitment_scheme_id()
    {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::ExpectedRoot),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id,
        });
    }
    if candidate_slice.scheme_id() != decl.commitment_scheme_id() {
        return Err(HashingCompositionRefusal::CommitmentSchemeMismatch {
            slot: Some(HashingInputSlot::CandidateSlice),
            expected_scheme_id: decl.commitment_scheme_id(),
            actual_scheme_id: candidate_slice.scheme_id(),
        });
    }
    if let Some(refusal) = check_merkle_capability_slices(
        decl,
        Some(HashingInputSlot::ExpectedRoot),
        expected_root.role(),
        expected_root.disclosure_mode(),
        expected_root.codec_kind(),
    ) {
        return Err(refusal);
    }
    if !decl
        .accepted_codec_kinds()
        .contains(&candidate_slice.codec_kind())
    {
        return Err(HashingCompositionRefusal::UnacceptedCodecKind {
            slot: Some(HashingInputSlot::CandidateSlice),
            codec_kind: candidate_slice.codec_kind(),
        });
    }
    if let Some(refusal) = check_verification_secret_slot(
        decl,
        expected_root.disclosure_mode() == Some(PlaintextRootDisclosureMode::Keyed),
        verification_secret,
    ) {
        return Err(refusal);
    }

    let verified_bytes = match expected_root {
        MerkleRootForm::PlaintextPublic { .. } => {
            HashingVerifiedBytesForm::PlaintextPublic { max_slice_bytes }
        }
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } => {
            HashingVerifiedBytesForm::PlaintextKeyed {
                scheme_id,
                max_slice_bytes,
            }
        }
        MerkleRootForm::Ciphertext { scheme_id, .. } => HashingVerifiedBytesForm::Ciphertext {
            scheme_id,
            max_slice_bytes,
        },
        MerkleRootForm::Sidecar { scheme_id, .. } => HashingVerifiedBytesForm::Sidecar {
            scheme_id,
            max_slice_bytes,
        },
        MerkleRootForm::PlaintextAbsent { .. } | MerkleRootForm::ClaimSet { .. } => {
            return Err(
                HashingCompositionRefusal::UnsupportedRootFormForSliceVerification {
                    expected_root_form: expected_root,
                },
            );
        }
    };

    Ok(HashingOutputForm::VerifySliceProof { verified_bytes })
}
