//! Unit tests proving secret-free [`super::HashingCompositionRefusal`] `Display` / `std::error::Error` formatting and
//! [`super::HashingAcceptanceFn`] function-pointer compatibility.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
    MerkleOutboardForm, MerkleRootForm, MerkleVerificationSecretFormOverrides,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode, build_merkle_verification_secret_form,
};

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingBoundedField, HashingByteInputRole,
    HashingCrossSlotRelation, HashingCustomizationMode, HashingInputSlot, HashingOperationKind,
    HashingOutputForm, HashingSecurityTier,
};

use super::{
    HashingAcceptanceDeps, HashingAcceptanceFn, HashingCompositionRefusal, accept_hashing_forms,
    build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload, mock_accept_hashing_forms,
};

fn assert_error_is_thread_safe_static<E: Error + Send + Sync + 'static>(
    err: &E,
) -> Option<&dyn Error> {
    err.source()
}

/// Covers: IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: HashingCompositionRefusal formats every closed variant using canonical identifier name() spellings and non-secret bounds via Display, implements Send + Sync + 'static Error, and mock_accept_hashing_forms satisfies HashingAcceptanceFn.
/// Arrange: all 23 HashingCompositionRefusal variants (covering Some and None optional slot/role/disclosure cases) and HashingAcceptanceFn bindings for accept_hashing_forms and mock_accept_hashing_forms.
/// Act: invoke accept_hashing_forms and mock_accept_hashing_forms via HashingAcceptanceFn pointers, format each refusal variant via Display, and inspect Error::source().
/// Assert: accept_hashing_forms and mock_accept_hashing_forms return their expected CommitMerkle output forms, and every formatted refusal is non-empty, carries its canonical identifier spellings, and exposes None from Error::source().
#[test]
fn hashing_composition_refusal_formats_all_variants_secret_free_and_implements_error_and_mock_fn() {
    // Arrange
    let deps: HashingAcceptanceDeps = build_hashing_acceptance_deps(Default::default());
    let prod_fn: HashingAcceptanceFn = accept_hashing_forms;
    let mock_fn: HashingAcceptanceFn = mock_accept_hashing_forms;
    let variants_and_expected_tokens: &[(HashingCompositionRefusal, &[&str])] = &[
        (
            HashingCompositionRefusal::OperationKindMismatch {
                expected_operation: HashingOperationKind::CommitMerkle,
                actual_operation: HashingOperationKind::ExpandXof,
            },
            &["commit_merkle", "expand_xof"],
        ),
        (
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::Plaintext,
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            &["plaintext", "public", "blake3_bao_1k"],
        ),
        (
            HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
                role: MerkleObjectRole::ClaimSet,
                disclosure_mode: None,
                member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            &["claim_set", "blake3_bao_1k"],
        ),
        (
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: Some(HashingInputSlot::Outboard),
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            &["outboard", "ct_merkle_512_4k_v1", "blake3_bao_1k"],
        ),
        (
            HashingCompositionRefusal::CommitmentSchemeMismatch {
                slot: None,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            &["ct_merkle_512_4k_v1", "blake3_bao_1k"],
        ),
        (
            HashingCompositionRefusal::SecurityTierMismatch {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                member_security_tier: HashingSecurityTier::Classical128,
            },
            &["post_quantum_category_5", "classical_128"],
        ),
        (
            HashingCompositionRefusal::UnacceptedObjectRole {
                role: MerkleObjectRole::Sidecar,
            },
            &["sidecar"],
        ),
        (
            HashingCompositionRefusal::UnacceptedDisclosureMode {
                disclosure_mode: PlaintextRootDisclosureMode::Absent,
            },
            &["absent"],
        ),
        (
            HashingCompositionRefusal::UnacceptedCodecKind {
                slot: Some(HashingInputSlot::CandidateSlice),
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            &["candidate_slice", "evm_abi"],
        ),
        (
            HashingCompositionRefusal::UnacceptedCodecKind {
                slot: None,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            &["field_frame"],
        ),
        (
            HashingCompositionRefusal::UnacceptedByteInputRole {
                slot: HashingInputSlot::PayloadBytes,
                input_role: HashingByteInputRole::DomainMessage,
            },
            &["payload_bytes", "domain_message"],
        ),
        (
            HashingCompositionRefusal::ByteInputRoleMismatch {
                slot: HashingInputSlot::ObjectBytes,
                expected_object_role: Some(MerkleObjectRole::Ciphertext),
                actual_input_role: HashingByteInputRole::AsServedPlaintext,
            },
            &["object_bytes", "ciphertext", "as_served_plaintext"],
        ),
        (
            HashingCompositionRefusal::ByteInputRoleMismatch {
                slot: HashingInputSlot::ObjectBytes,
                expected_object_role: None,
                actual_input_role: HashingByteInputRole::ClaimSetTranscript,
            },
            &["object_bytes", "claim_set_transcript"],
        ),
        (
            HashingCompositionRefusal::UnacceptedCustomizationMode {
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
            &["domain_separated"],
        ),
        (
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation: HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice,
            },
            &["expected_root_matches_candidate_slice"],
        ),
        (
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: Some(HashingInputSlot::DigestSource),
                field: HashingBoundedField::SingleUseDeclaredBytes,
                min_bytes: 1,
                max_bytes: 64,
                actual_bytes: 128,
            },
            &["digest_source", "single_use_declared_bytes", "128"],
        ),
        (
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: None,
                field: HashingBoundedField::XofOutputByteLength,
                min_bytes: 1,
                max_bytes: 128,
                actual_bytes: 0,
            },
            &["xof_output_byte_length", "128"],
        ),
        (
            HashingCompositionRefusal::SliceRangeExceedsStageLimit {
                stage_max_slice_bytes: 1_024,
                range_max_slice_bytes: 4_096,
            },
            &["1024", "4096"],
        ),
        (
            HashingCompositionRefusal::OutboardUnsupportedForRootForm {
                target_root_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            &["plaintext", "absent", "field_frame"],
        ),
        (
            HashingCompositionRefusal::UnsupportedRootFormForSliceVerification {
                expected_root_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            &["claim_set", "evm_abi"],
        ),
        (
            HashingCompositionRefusal::MissingVerificationSecretForKeyedPlaintext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            &["blake3_bao_1k"],
        ),
        (
            HashingCompositionRefusal::UnexpectedVerificationSecret {
                actual_secret_form: build_merkle_verification_secret_form(
                    MerkleVerificationSecretFormOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        codec_kind: Some(MerkleCodecKind::EvmAbi),
                    },
                ),
            },
            &["ct_merkle_512_4k_v1", "evm_abi"],
        ),
        (
            HashingCompositionRefusal::ExpectedRootSliceMismatch {
                expected_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                candidate_slice_form: MerkleVerifiedSliceForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            &["plaintext", "public", "ciphertext", "field_frame"],
        ),
        (
            HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase {
                slot: HashingInputSlot::ChallengeRequest,
                actual_form: MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            &["challenge_request", "audit_packet", "ct_merkle_512_4k_v1"],
        ),
        (
            HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            &["blake3_bao_1k"],
        ),
        (
            HashingCompositionRefusal::ConfidentialSourceRequiresSecretOutput {
                operation: HashingOperationKind::DigestBytes64,
            },
            &["digest_bytes64"],
        ),
        (
            HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput {
                operation: HashingOperationKind::ExpandXof,
            },
            &["expand_xof"],
        ),
        (
            HashingCompositionRefusal::SecretDigestWidthMismatch {
                expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                actual_bytes: 32,
            },
            &["64", "32"],
        ),
    ];

    // Act
    let prod_result = prod_fn(
        &deps,
        build_hashing_acceptance_params(Default::default()),
        build_hashing_acceptance_payload(Default::default()),
    );
    let mock_result = mock_fn(
        &deps,
        build_hashing_acceptance_params(Default::default()),
        build_hashing_acceptance_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        prod_result,
        Ok(HashingOutputForm::CommitMerkle {
            root: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            outboard: Some(MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
        })
    );
    assert_eq!(
        mock_result,
        Ok(HashingOutputForm::CommitMerkle {
            root: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            outboard: None,
        })
    );
    for (refusal, tokens) in variants_and_expected_tokens {
        let rendered = refusal.to_string();
        assert!(!rendered.is_empty());
        assert!(assert_error_is_thread_safe_static(refusal).is_none());
        for token in *tokens {
            assert!(
                rendered.contains(token),
                "Display output '{rendered}' missing canonical token '{token}'"
            );
        }
    }
} // hashing_composition_refusal_formats_all_variants_secret_free_and_implements_error_and_mock_fn
