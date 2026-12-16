//! Unit tests proving `VerifySliceProof` expected-root, cross-slot relation, and cross-codec slice-verification
//! acceptance and refusals for [`super::accept_hashing_forms`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerificationSecretFormOverrides,
    MerkleVerifiedSliceForm, build_merkle_verification_secret_form,
};

use crate::declaration::{
    HashingCrossSlotRelation, HashingInputForm, HashingMemberDeclarationConstructorParamsOverrides,
    HashingOutputForm, HashingStagePlanParams, HashingVerifiedBytesForm,
    build_hashing_member_declaration,
};

use super::{
    HashingAcceptanceParamsOverrides, HashingAcceptancePayloadOverrides, HashingCompositionRefusal,
    accept_hashing_forms, build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload,
};

/// Covers: IC-05, CR-02, BRANCH-VERIFY-SLICE-UNSUPPORTED-EXPECTED-ROOT
/// Contract: accept_hashing_forms refuses PlaintextAbsent and ClaimSet expected_root forms on VerifySliceProof ahead of Option C1 and capability-slice checks.
/// Arrange: Blake3Bao1k declaration paired with VerifySliceProof inputs carrying PlaintextAbsent and ClaimSet on HashingInputSlot::ExpectedRoot.
/// Act: invoke accept_hashing_forms on both unsupported expected_root forms.
/// Assert: returns Err(HashingCompositionRefusal::UnsupportedRootFormForSliceVerification) carrying the exact expected_root_form.
#[test]
fn accept_hashing_forms_refuses_plaintext_absent_and_claim_set_expected_roots_on_verify_slice_proof()
 {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let blake3_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });
    // Act
    let absent_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(blake3_decl.clone()),
            stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 4_096,
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::VerifySliceProof {
                expected_root: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: None,
            }),
        }),
    );
    let claim_set_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(blake3_decl),
            stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 4_096,
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::VerifySliceProof {
                expected_root: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: None,
            }),
        }),
    );

    // Assert
    assert_eq!(
        absent_outcome,
        Err(
            HashingCompositionRefusal::UnsupportedRootFormForSliceVerification {
                expected_root_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            }
        )
    );
    assert_eq!(
        claim_set_outcome,
        Err(
            HashingCompositionRefusal::UnsupportedRootFormForSliceVerification {
                expected_root_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            }
        )
    );
} // accept_hashing_forms_refuses_plaintext_absent_and_claim_set_expected_roots_on_verify_slice_proof

/// Covers: IC-05, CR-02, BRANCH-VERIFY-SLICE-CROSS-SLOT-REFUSAL
/// Contract: accept_hashing_forms requires declared ExpectedRootMatchesCandidateSlice and exact (role, scheme_id, disclosure_mode) agreement across ExpectedRoot and CandidateSlice.
/// Arrange: VerifySliceProof under a declaration omitting ExpectedRootMatchesCandidateSlice, and VerifySliceProof pairing PlaintextPublic ExpectedRoot with PlaintextKeyed CandidateSlice.
/// Act: invoke accept_hashing_forms on both cross-slot slice-verification refusal cases.
/// Assert: returns MissingRequiredCrossSlotRelation (ExpectedRootMatchesCandidateSlice) and ExpectedRootSliceMismatch.
#[test]
fn accept_hashing_forms_refuses_missing_expected_root_slice_relation_or_mismatched_root_and_slice_forms()
 {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let no_slice_relation_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                HashingCrossSlotRelation::CustodyChallengeMatchesScheme,
            ])),
            ..Default::default()
        });
    // Act
    let missing_relation = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(no_slice_relation_decl),
            stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 4_096,
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::VerifySliceProof {
                expected_root: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: None,
            }),
        }),
    );
    let mismatched_forms = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: None,
            stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 4_096,
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::VerifySliceProof {
                expected_root: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                candidate_slice: MerkleVerifiedSliceForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: None,
            }),
        }),
    );

    // Assert
    assert_eq!(
        missing_relation,
        Err(
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation: HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice,
            }
        )
    );
    assert_eq!(
        mismatched_forms,
        Err(HashingCompositionRefusal::ExpectedRootSliceMismatch {
            expected_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            candidate_slice_form: MerkleVerifiedSliceForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
    );
} // accept_hashing_forms_refuses_missing_expected_root_slice_relation_or_mismatched_root_and_slice_forms

/// Covers: IC-05, CR-02, BRANCH-VERIFY-SLICE-PROOF-ACCEPTED
/// Contract: accept_hashing_forms inherits role, scheme, and disclosure mode from ExpectedRoot into HashingVerifiedBytesForm while admitting distinct EvmAbi and FieldFrame codecs across ExpectedRoot and CandidateSlice.
/// Arrange: EvmAbi ExpectedRoot paired with FieldFrame CandidateSlice across PlaintextPublic and Blake3Bao1k PlaintextKeyed VerifySliceProof configurations.
/// Act: invoke accept_hashing_forms on both cross-codec VerifySliceProof stages.
/// Assert: returns Ok(HashingOutputForm::VerifySliceProof) carrying HashingVerifiedBytesForm bound to stage max_slice_bytes.
#[test]
fn accept_hashing_forms_inherits_verified_bytes_form_and_allows_cross_codec_slice_verification() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let blake3_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });

    // Act
    let public_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: None,
            stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 16_384,
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::VerifySliceProof {
                expected_root: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: None,
            }),
        }),
    );
    let keyed_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(blake3_decl),
            stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 2_048,
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::VerifySliceProof {
                expected_root: MerkleRootForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                candidate_slice: MerkleVerifiedSliceForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: Some(build_merkle_verification_secret_form(
                    MerkleVerificationSecretFormOverrides {
                        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                        codec_kind: None,
                    },
                )),
            }),
        }),
    );

    // Assert
    assert_eq!(
        public_outcome,
        Ok(HashingOutputForm::VerifySliceProof {
            verified_bytes: HashingVerifiedBytesForm::PlaintextPublic {
                max_slice_bytes: 16_384,
            },
        })
    );
    assert_eq!(
        keyed_outcome,
        Ok(HashingOutputForm::VerifySliceProof {
            verified_bytes: HashingVerifiedBytesForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                max_slice_bytes: 2_048,
            },
        })
    );
} // accept_hashing_forms_inherits_verified_bytes_form_and_allows_cross_codec_slice_verification
