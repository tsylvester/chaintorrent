//! Unit tests proving closed-set ordering, [`super::HashingInvocationKind`] projections, and
//! [`super::HashingPortParams`] metadata projections.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    HashingCustomizationMode, HashingDomainTagConstructorParamsOverrides, HashingOperationKind,
    HashingSecurityTier, HashingStagePlanParams, HashingXofOutputTarget, build_hashing_domain_tag,
};

use super::{
    HashingInvocationKind, HashingPortParams, HashingPortParamsOverrides, build_hashing_port_params,
};

/// Covers: CR-02, BRANCH-CLOSED-SET-ORDER
/// Contract: HashingInvocationKind::ALL ascends strictly under Ord and nonzero wire_code with BTreeSet iteration matching ALL, and HashingPortParams orders strictly across all seven HashingStagePlanParams variants and differing carried descriptor fields.
/// Arrange: HashingInvocationKind::ALL, reverse-inserted BTreeSet, one HashingPortParams per HashingStagePlanParams variant in declared order, and same-variant HashingPortParams pairs differing in emit_outboard and max_slice_bytes.
/// Act: compare adjacent pairs in ALL and across the seven variant HashingPortParams instances, collect BTreeSet entries, and compare same-variant field-differing HashingPortParams pairs.
/// Assert: ALL and wire_code strictly ascend, BTreeSet iteration equals ALL, the seven variant HashingPortParams instances strictly ascend, and field-differing same-variant pairs order deterministically by carried fields.
#[test]
fn invocation_kind_and_port_params_satisfy_strict_canonical_closed_set_ordering() {
    // Arrange
    let all_kinds = HashingInvocationKind::ALL;
    let kind_set = BTreeSet::from([
        HashingInvocationKind::ResumeByKey,
        HashingInvocationKind::Fresh,
        HashingInvocationKind::ResumeByKey,
    ]);
    let domain_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"ct.port.order.v1".to_vec()),
    });
    let variant_params = [
        build_hashing_port_params(HashingPortParamsOverrides {
            plan_params: Some(HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                emit_outboard: false,
            }),
        }),
        build_hashing_port_params(HashingPortParamsOverrides {
            plan_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                max_slice_bytes: 1_024,
            }),
        }),
        build_hashing_port_params(HashingPortParamsOverrides {
            plan_params: Some(HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 1_024,
            }),
        }),
        build_hashing_port_params(HashingPortParamsOverrides {
            plan_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                output_codec_kind: MerkleCodecKind::FieldFrame,
            }),
        }),
        build_hashing_port_params(HashingPortParamsOverrides {
            plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
        }),
        build_hashing_port_params(HashingPortParamsOverrides {
            plan_params: Some(HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag: domain_tag.clone(),
                secret_output_form: None,
            }),
        }),
        build_hashing_port_params(HashingPortParamsOverrides {
            plan_params: Some(HashingStagePlanParams::ExpandXof {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                output_target: HashingXofOutputTarget::PublicBytes {
                    output_byte_length: 64,
                },
            }),
        }),
    ];
    let commit_without_outboard = build_hashing_port_params(HashingPortParamsOverrides {
        plan_params: Some(HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: false,
        }),
    });
    let commit_with_outboard = build_hashing_port_params(HashingPortParamsOverrides {
        plan_params: Some(HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: true,
        }),
    });
    let extract_small = build_hashing_port_params(HashingPortParamsOverrides {
        plan_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 1_024,
        }),
    });
    let extract_large = build_hashing_port_params(HashingPortParamsOverrides {
        plan_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 8_192,
        }),
    });

    // Act
    let ordered_kinds: Vec<HashingInvocationKind> = kind_set.into_iter().collect();
    let params_set: BTreeSet<HashingPortParams> = variant_params.iter().cloned().collect();
    let ordered_params: Vec<HashingPortParams> = params_set.into_iter().collect();

    // Assert
    for pair in all_kinds.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(ordered_kinds, all_kinds.to_vec());
    for pair in variant_params.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(ordered_params, variant_params.to_vec());
    assert!(commit_without_outboard < commit_with_outboard);
    assert!(extract_small < extract_large);
} // invocation_kind_and_port_params_satisfy_strict_canonical_closed_set_ordering

/// Covers: CR-02, BRANCH-INVOCATION-KIND-SPELLING-AND-WIRE-CODE, BRANCH-INVOCATION-KIND-ADMITS-IN-PROCESS-FRESH, BRANCH-INVOCATION-KIND-REFUSES-RESUME-BY-KEY
/// Contract: HashingInvocationKind maps Fresh and ResumeByKey to distinct canonical snake-case spellings and nonzero wire codes reserving 0_u8, admitting in-process execution on Fresh and refusing ResumeByKey.
/// Arrange: table of closed HashingInvocationKind variants with independent expected (name, wire_code, admits_in_process_hashing) tuples.
/// Act: evaluate name, wire_code, and admits_in_process_hashing for every closed variant in the table.
/// Assert: each variant matches its expected tuple, every wire_code is nonzero, and all spellings and wire codes across ALL are distinct.
#[test]
fn invocation_kind_projects_canonical_spellings_nonzero_wire_codes_and_in_process_admission() {
    // Arrange
    let cases = [
        (
            "fresh_arm",
            "BRANCH-INVOCATION-KIND-SPELLING-AND-WIRE-CODE, BRANCH-INVOCATION-KIND-ADMITS-IN-PROCESS-FRESH",
            HashingInvocationKind::Fresh,
            "fresh",
            1_u8,
            true,
        ),
        (
            "resume_by_key_arm",
            "BRANCH-INVOCATION-KIND-SPELLING-AND-WIRE-CODE, BRANCH-INVOCATION-KIND-REFUSES-RESUME-BY-KEY",
            HashingInvocationKind::ResumeByKey,
            "resume_by_key",
            2_u8,
            false,
        ),
    ];

    // Act
    let spellings: BTreeSet<&'static str> = HashingInvocationKind::ALL
        .iter()
        .map(|kind| kind.name())
        .collect();
    let wire_codes: BTreeSet<u8> = HashingInvocationKind::ALL
        .iter()
        .map(|kind| kind.wire_code())
        .collect();

    // Assert
    assert_eq!(cases.len(), HashingInvocationKind::ALL.len());
    for (case_name, branch_tag, kind, expected_name, expected_code, expected_admits) in cases {
        assert_eq!(
            kind.name(),
            expected_name,
            "case: {case_name} ({branch_tag})"
        );
        assert_eq!(
            kind.wire_code(),
            expected_code,
            "case: {case_name} ({branch_tag})"
        );
        assert_ne!(kind.wire_code(), 0_u8, "case: {case_name} ({branch_tag})");
        assert_eq!(
            kind.admits_in_process_hashing(),
            expected_admits,
            "case: {case_name} ({branch_tag})"
        );
    }
    assert_eq!(spellings.len(), HashingInvocationKind::ALL.len());
    assert_eq!(wire_codes.len(), HashingInvocationKind::ALL.len());
} // invocation_kind_projects_canonical_spellings_nonzero_wire_codes_and_in_process_admission

/// Covers: CR-02, EC-02, SW-04, BRANCH-PORT-PARAMS-OPERATION-KIND, BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS
/// Contract: HashingPortParams projects operation_kind across all seven HashingStagePlanParams arms and projects target_root_form, Option C1 target_commitment_scheme_id, target_disclosure_mode, merkle_codec_kind, and None secret_output_descriptor across every MerkleRootForm role and disclosure mode on CommitMerkle.
/// Arrange: seven HashingPortParams instances spanning all HashingStagePlanParams arms and six CommitMerkle HashingPortParams instances spanning PlaintextPublic, PlaintextKeyed, PlaintextAbsent, Ciphertext, Sidecar, and ClaimSet.
/// Act: evaluate operation_kind across all seven operation cases and evaluate all five projection accessors across the six CommitMerkle root-form cases.
/// Assert: every operation case projects its matching HashingOperationKind, and every CommitMerkle case matches its Option C1 scheme, disclosure mode, codec kind, and None secret output descriptor.
#[test]
fn port_params_projects_operation_kind_and_commit_merkle_option_c1_metadata() {
    // Arrange
    let domain_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"ct.port.ops.v1".to_vec()),
    });
    let operation_cases = [
        (
            "commit_merkle",
            "BRANCH-PORT-PARAMS-OPERATION-KIND",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: true,
                }),
            }),
            HashingOperationKind::CommitMerkle,
        ),
        (
            "extract_verified_slice",
            "BRANCH-PORT-PARAMS-OPERATION-KIND",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                }),
            }),
            HashingOperationKind::ExtractVerifiedSlice,
        ),
        (
            "verify_slice_proof",
            "BRANCH-PORT-PARAMS-OPERATION-KIND",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                }),
            }),
            HashingOperationKind::VerifySliceProof,
        ),
        (
            "answer_custody_challenge",
            "BRANCH-PORT-PARAMS-OPERATION-KIND",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                }),
            }),
            HashingOperationKind::AnswerCustodyChallenge,
        ),
        (
            "audit_custody_response",
            "BRANCH-PORT-PARAMS-OPERATION-KIND",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
            }),
            HashingOperationKind::AuditCustodyResponse,
        ),
        (
            "digest_bytes64",
            "BRANCH-PORT-PARAMS-OPERATION-KIND",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: domain_tag.clone(),
                    secret_output_form: None,
                }),
            }),
            HashingOperationKind::DigestBytes64,
        ),
        (
            "expand_xof",
            "BRANCH-PORT-PARAMS-OPERATION-KIND",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag,
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 48,
                    },
                }),
            }),
            HashingOperationKind::ExpandXof,
        ),
    ];

    let commit_cases = [
        (
            "plaintext_public_field_frame",
            "BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS",
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            Some(CommitmentSchemeId::CtMerkle512_4kV1),
            Some(PlaintextRootDisclosureMode::Public),
            Some(MerkleCodecKind::FieldFrame),
        ),
        (
            "plaintext_keyed_blake3_evm_abi",
            "BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS",
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            Some(CommitmentSchemeId::Blake3Bao1k),
            Some(PlaintextRootDisclosureMode::Keyed),
            Some(MerkleCodecKind::EvmAbi),
        ),
        (
            "plaintext_absent_field_frame",
            "BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS",
            MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            None,
            Some(PlaintextRootDisclosureMode::Absent),
            Some(MerkleCodecKind::FieldFrame),
        ),
        (
            "ciphertext_blake3_field_frame",
            "BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS",
            MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            Some(CommitmentSchemeId::Blake3Bao1k),
            None,
            Some(MerkleCodecKind::FieldFrame),
        ),
        (
            "sidecar_ct_merkle_evm_abi",
            "BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS",
            MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            Some(CommitmentSchemeId::CtMerkle512_4kV1),
            None,
            Some(MerkleCodecKind::EvmAbi),
        ),
        (
            "claim_set_evm_abi",
            "BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS",
            MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            Some(CommitmentSchemeId::CtMerkle512_4kV1),
            None,
            Some(MerkleCodecKind::EvmAbi),
        ),
    ];

    // Act
    let actual_operations: Vec<(&str, &str, HashingOperationKind, HashingOperationKind)> =
        operation_cases
            .into_iter()
            .map(|(case_name, branch_tag, params, expected_kind)| {
                (
                    case_name,
                    branch_tag,
                    params.operation_kind(),
                    expected_kind,
                )
            })
            .collect();
    let actual_commits = commit_cases.map(
        |(
            case_name,
            branch_tag,
            root_form,
            expected_scheme,
            expected_disclosure,
            expected_codec,
        )| {
            let params = build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::CommitMerkle {
                    target_root_form: root_form,
                    emit_outboard: false,
                }),
            });
            (
                case_name,
                branch_tag,
                (
                    params.target_root_form(),
                    params.target_commitment_scheme_id(),
                    params.target_disclosure_mode(),
                    params.merkle_codec_kind(),
                    params.secret_output_descriptor(),
                ),
                (
                    Some(root_form),
                    expected_scheme,
                    expected_disclosure,
                    expected_codec,
                    None,
                ),
            )
        },
    );

    // Assert
    assert_eq!(actual_operations.len(), HashingOperationKind::ALL.len());
    for (case_name, branch_tag, actual_kind, expected_kind) in actual_operations {
        assert_eq!(
            actual_kind, expected_kind,
            "operation case: {case_name} ({branch_tag})"
        );
    }
    for (case_name, branch_tag, projected, expected) in actual_commits {
        assert_eq!(
            projected, expected,
            "commit case: {case_name} ({branch_tag})"
        );
    }
} // port_params_projects_operation_kind_and_commit_merkle_option_c1_metadata

/// Covers: CR-02, EC-02, SW-04, BRANCH-PORT-PARAMS-ANSWER-CHALLENGE-CODEC-PROJECTION, BRANCH-PORT-PARAMS-SLICE-AND-AUDIT-PROJECTIONS, BRANCH-PORT-PARAMS-SECRET-OUTPUT-DESCRIPTOR-PRESENT, BRANCH-PORT-PARAMS-PUBLIC-DIGEST-OR-XOF-PROJECTIONS
/// Contract: HashingPortParams projects output_codec_kind on AnswerCustodyChallenge, None across all projections on ExtractVerifiedSlice, VerifySliceProof, AuditCustodyResponse, public DigestBytes64, and public ExpandXof, and Some(SecretFormDescriptor) on secret DigestBytes64 and secret ExpandXof.
/// Arrange: table of nine non-CommitMerkle HashingPortParams cases covering AnswerCustodyChallenge (FieldFrame and EvmAbi), ExtractVerifiedSlice, VerifySliceProof, AuditCustodyResponse, secret and public DigestBytes64, and secret and public ExpandXof.
/// Act: evaluate (target_root_form, target_commitment_scheme_id, target_disclosure_mode, merkle_codec_kind, secret_output_descriptor) across all nine cases.
/// Assert: every case equals its independent expected projection tuple.
#[test]
fn port_params_projects_custody_codec_slice_audit_and_digest_or_xof_secret_descriptors() {
    // Arrange
    let domain_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"ct.port.non-commit.v1".to_vec()),
    });
    let digest_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let xof_secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let cases = [
        (
            "answer_challenge_field_frame",
            "BRANCH-PORT-PARAMS-ANSWER-CHALLENGE-CODEC-PROJECTION",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                }),
            }),
            (None, None, None, Some(MerkleCodecKind::FieldFrame), None),
        ),
        (
            "answer_challenge_evm_abi",
            "BRANCH-PORT-PARAMS-ANSWER-CHALLENGE-CODEC-PROJECTION",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::EvmAbi,
                }),
            }),
            (None, None, None, Some(MerkleCodecKind::EvmAbi), None),
        ),
        (
            "extract_verified_slice",
            "BRANCH-PORT-PARAMS-SLICE-AND-AUDIT-PROJECTIONS",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 16_384,
                }),
            }),
            (None, None, None, None, None),
        ),
        (
            "verify_slice_proof",
            "BRANCH-PORT-PARAMS-SLICE-AND-AUDIT-PROJECTIONS",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 16_384,
                }),
            }),
            (None, None, None, None, None),
        ),
        (
            "audit_custody_response",
            "BRANCH-PORT-PARAMS-SLICE-AND-AUDIT-PROJECTIONS",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
            }),
            (None, None, None, None, None),
        ),
        (
            "digest_bytes64_secret_output",
            "BRANCH-PORT-PARAMS-SECRET-OUTPUT-DESCRIPTOR-PRESENT",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: domain_tag.clone(),
                    secret_output_form: Some(digest_secret_form),
                }),
            }),
            (None, None, None, None, Some(digest_secret_form)),
        ),
        (
            "expand_xof_secret_output",
            "BRANCH-PORT-PARAMS-SECRET-OUTPUT-DESCRIPTOR-PRESENT",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: domain_tag.clone(),
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: xof_secret_form,
                    },
                }),
            }),
            (None, None, None, None, Some(xof_secret_form)),
        ),
        (
            "digest_bytes64_public_output",
            "BRANCH-PORT-PARAMS-PUBLIC-DIGEST-OR-XOF-PROJECTIONS",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: domain_tag.clone(),
                    secret_output_form: None,
                }),
            }),
            (None, None, None, None, None),
        ),
        (
            "expand_xof_public_output",
            "BRANCH-PORT-PARAMS-PUBLIC-DIGEST-OR-XOF-PROJECTIONS",
            build_hashing_port_params(HashingPortParamsOverrides {
                plan_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag,
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 128,
                    },
                }),
            }),
            (None, None, None, None, None),
        ),
    ];

    // Act
    let evaluated = cases.map(|(case_name, branch_tag, params, expected)| {
        (
            case_name,
            branch_tag,
            (
                params.target_root_form(),
                params.target_commitment_scheme_id(),
                params.target_disclosure_mode(),
                params.merkle_codec_kind(),
                params.secret_output_descriptor(),
            ),
            expected,
        )
    });

    // Assert
    for (case_name, branch_tag, actual, expected) in evaluated {
        assert_eq!(
            actual, expected,
            "projection case: {case_name} ({branch_tag})"
        );
    }
} // port_params_projects_custody_codec_slice_audit_and_digest_or_xof_secret_descriptors
