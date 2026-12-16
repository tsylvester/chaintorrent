//! Unit tests proving `CommitMerkle` outboard support and output forms, `SliceMaxBytes` and `SliceRange` bounds,
//! and `ExtractVerifiedSlice` output forms for [`super::accept_hashing_forms`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretFormOverrides, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
    build_merkle_verification_secret_form,
};

use crate::declaration::{
    HashingBoundedField, HashingByteInputFormOverrides, HashingByteInputRole, HashingInputForm,
    HashingInputSlot, HashingMemberDeclarationConstructorParamsOverrides, HashingOutputForm,
    HashingSliceRangeFormOverrides, HashingStagePlanParams, build_hashing_byte_input_form,
    build_hashing_member_declaration, build_hashing_slice_range_form,
};

use super::{
    HashingAcceptanceParamsOverrides, HashingAcceptancePayloadOverrides, HashingCompositionRefusal,
    accept_hashing_forms, build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload,
};

/// Covers: IC-05, CR-02, BRANCH-OUTBOARD-UNSUPPORTED-FOR-ROOT-FORM
/// Contract: accept_hashing_forms refuses CommitMerkle emit_outboard: true on PlaintextAbsent and ClaimSet target roots ahead of capability-slice checks.
/// Arrange: CtMerkle512_4kV1 declaration excluding Plaintext/ClaimSet roles and Absent disclosure, paired with emit_outboard: true on PlaintextAbsent and ClaimSet.
/// Act: invoke accept_hashing_forms on both unsupported outboard target_root_form variants.
/// Assert: returns Err(HashingCompositionRefusal::OutboardUnsupportedForRootForm) carrying the exact target_root_form.
#[test]
fn accept_hashing_forms_refuses_outboard_emission_on_plaintext_absent_and_claim_set_roots() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let restricted_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_object_roles: Some(BTreeSet::from([MerkleObjectRole::Ciphertext])),
            accepted_disclosure_modes: Some(BTreeSet::from([PlaintextRootDisclosureMode::Keyed])),
            ..Default::default()
        });
    // Act
    let absent_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(restricted_decl.clone()),
            stage_params: Some(HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                emit_outboard: true,
            }),
        }),
        build_hashing_acceptance_payload(Default::default()),
    );
    let claim_set_outcome = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(restricted_decl),
            stage_params: Some(HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                emit_outboard: true,
            }),
        }),
        build_hashing_acceptance_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        absent_outcome,
        Err(HashingCompositionRefusal::OutboardUnsupportedForRootForm {
            target_root_form: MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
    );
    assert_eq!(
        claim_set_outcome,
        Err(HashingCompositionRefusal::OutboardUnsupportedForRootForm {
            target_root_form: MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        })
    );
} // accept_hashing_forms_refuses_outboard_emission_on_plaintext_absent_and_claim_set_roots

/// Covers: IC-05, CR-02, BRANCH-COMMIT-MERKLE-ACCEPTED
/// Contract: accept_hashing_forms computes HashingOutputForm::CommitMerkle with matching MerkleOutboardForm when emit_outboard is true and None when false.
/// Arrange: CtMerkle512_4kV1 and Blake3Bao1k declarations paired with PlaintextPublic, PlaintextKeyed, PlaintextAbsent, Ciphertext, Sidecar, and ClaimSet CommitMerkle stages.
/// Act: invoke accept_hashing_forms on each valid CommitMerkle configuration.
/// Assert: returns Ok(HashingOutputForm::CommitMerkle) preserving target_root_form and computing the exact optional MerkleOutboardForm.
#[test]
fn accept_hashing_forms_computes_commit_merkle_output_forms_across_root_and_outboard_combinations()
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
            "plaintext_public_with_outboard",
            build_hashing_acceptance_params(Default::default()),
            build_hashing_acceptance_payload(Default::default()),
            HashingOutputForm::CommitMerkle {
                root: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                outboard: Some(MerkleOutboardForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
            },
        ),
        (
            "blake3_plaintext_keyed_with_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(blake3_decl),
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    emit_outboard: true,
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
            HashingOutputForm::CommitMerkle {
                root: MerkleRootForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                outboard: Some(MerkleOutboardForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
            },
        ),
        (
            "plaintext_absent_without_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextAbsent {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    emit_outboard: false,
                }),
            }),
            build_hashing_acceptance_payload(Default::default()),
            HashingOutputForm::CommitMerkle {
                root: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                outboard: None,
            },
        ),
        (
            "ciphertext_with_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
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
            HashingOutputForm::CommitMerkle {
                root: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                outboard: Some(MerkleOutboardForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
            },
        ),
        (
            "sidecar_without_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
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
            HashingOutputForm::CommitMerkle {
                root: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                outboard: None,
            },
        ),
        (
            "claim_set_without_outboard",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::ClaimSet {
                        codec_kind: MerkleCodecKind::FieldFrame,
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
            HashingOutputForm::CommitMerkle {
                root: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                outboard: None,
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
} // accept_hashing_forms_computes_commit_merkle_output_forms_across_root_and_outboard_combinations

/// Covers: IC-05, BRANCH-SLICE-MAX-BYTES-OR-RANGE-REFUSAL
/// Contract: accept_hashing_forms refuses stage max_slice_bytes or slice_range.max_slice_bytes exceeding member SliceMaxBytes ceiling and slice_range exceeding stage max_slice_bytes.
/// Arrange: member declaration capping max_verified_slice_bytes at 4096 paired with over-ceiling ExtractVerifiedSlice/VerifySliceProof stage and SliceRange inputs.
/// Act: invoke accept_hashing_forms across stage bound, SliceRange slot bound, and SliceRangeExceedsStageLimit cases.
/// Assert: returns FormBoundOutOfRange (slot None or Some(SliceRange)) or SliceRangeExceedsStageLimit.
#[test]
fn accept_hashing_forms_refuses_slice_max_bytes_out_of_range_and_slice_range_exceeding_stage_limit()
{
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let capped_slice_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_verified_slice_bytes: Some(4_096),
            ..Default::default()
        });
    let cases = [
        (
            "stage_max_slice_bytes_exceeds_member_ceiling",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_slice_decl.clone()),
                stage_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 8_192,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::VerifySliceProof {
                    expected_root: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: None,
                field: HashingBoundedField::SliceMaxBytes,
                min_bytes: 0,
                max_bytes: 4_096,
                actual_bytes: 8_192,
            },
        ),
        (
            "slice_range_slot_exceeds_member_ceiling",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_slice_decl.clone()),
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
                        max_slice_bytes: Some(8_192),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: Some(HashingInputSlot::SliceRange),
                field: HashingBoundedField::SliceMaxBytes,
                min_bytes: 0,
                max_bytes: 4_096,
                actual_bytes: 8_192,
            },
        ),
        (
            "slice_range_exceeds_stage_max_slice_bytes",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_slice_decl),
                stage_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 1_024,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExtractVerifiedSlice {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    slice_range: build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(2_048),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingCompositionRefusal::SliceRangeExceedsStageLimit {
                stage_max_slice_bytes: 1_024,
                range_max_slice_bytes: 2_048,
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
} // accept_hashing_forms_refuses_slice_max_bytes_out_of_range_and_slice_range_exceeding_stage_limit

/// Covers: IC-05, CR-02, BRANCH-EXTRACT-VERIFIED-SLICE-ACCEPTED
/// Contract: accept_hashing_forms inherits role, commitment scheme, disclosure mode, and codec kind from HashingInputSlot::Outboard into MerkleVerifiedSliceForm, admitting 0-byte root-leaf slice ceilings.
/// Arrange: valid ExtractVerifiedSlice inputs across PlaintextPublic (0-byte ceiling), PlaintextKeyed, Ciphertext, and Sidecar outboard forms.
/// Act: invoke accept_hashing_forms on each valid ExtractVerifiedSlice configuration.
/// Assert: returns Ok(HashingOutputForm::ExtractVerifiedSlice) carrying the exact inherited MerkleVerifiedSliceForm.
#[test]
fn accept_hashing_forms_inherits_verified_slice_form_from_outboard_on_extract_verified_slice() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let cases = [
        (
            "zero_byte_plaintext_public_slice_extraction",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 0,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExtractVerifiedSlice {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    slice_range: build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(0),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingOutputForm::ExtractVerifiedSlice {
                verified_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
        (
            "plaintext_keyed_slice_extraction",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExtractVerifiedSlice {
                    object_bytes: build_hashing_byte_input_form(Default::default()),
                    outboard: MerkleOutboardForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    slice_range: build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(4_096),
                    }),
                    verification_secret: Some(build_merkle_verification_secret_form(
                        MerkleVerificationSecretFormOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            codec_kind: None,
                        },
                    )),
                }),
            }),
            HashingOutputForm::ExtractVerifiedSlice {
                verified_slice: MerkleVerifiedSliceForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
        ),
        (
            "ciphertext_slice_extraction",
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
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    slice_range: build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(4_096),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingOutputForm::ExtractVerifiedSlice {
                verified_slice: MerkleVerifiedSliceForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
        ),
        (
            "sidecar_slice_extraction",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExtractVerifiedSlice {
                    object_bytes: build_hashing_byte_input_form(HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::HeaderSidecar),
                        max_payload_bytes: None,
                    }),
                    outboard: MerkleOutboardForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    slice_range: build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(4_096),
                    }),
                    verification_secret: None,
                }),
            }),
            HashingOutputForm::ExtractVerifiedSlice {
                verified_slice: MerkleVerifiedSliceForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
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
} // accept_hashing_forms_inherits_verified_slice_form_from_outboard_on_extract_verified_slice
