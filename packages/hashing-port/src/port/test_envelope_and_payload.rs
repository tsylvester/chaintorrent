//! Unit tests proving non-consuming metadata and single-use input descriptor inspection across
//! [`super::HashingInvocationEnvelope`] and [`super::HashingPortPayload`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm, MerkleVerifiedSliceForm, build_merkle_custody_challenge_product,
    build_merkle_outboard_product, build_merkle_root_product, build_merkle_verified_slice_product,
    build_related_merkle_custody_challenge_pair,
};

use crate::declaration::{
    HashingByteInputForm, HashingByteInputRole, HashingDigestSourceForm, HashingDigestSourceInput,
    HashingInput, HashingInputForm, HashingOperationKind, HashingSingleUseInputForm,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSliceRangeForm,
    build_hashing_byte_input_product, build_hashing_secret_input_product,
    build_hashing_single_use_input_product, build_hashing_slice_range_product,
};

use super::{
    HashingInvocationEnvelope, HashingInvocationKind, HashingPortPayloadOverrides,
    build_hashing_port_payload,
};

/// Covers: CR-02, EC-02, SW-04, BRANCH-ENVELOPE-INSPECT-FRESH, BRANCH-ENVELOPE-INSPECT-RESUME-BY-KEY
/// Contract: HashingInvocationEnvelope and HashingPortPayload project idempotency_key, Fresh kind, borrowed input reference, input_form, and operation_kind across all seven HashingInput arms without consuming custody, and project ResumeByKey kind with None across input, input_form, operation_kind, and single_use_input_descriptor.
/// Arrange: explicit InnerFamilyCall and SagaCompensation StageIdempotencyKey values, seven Fresh HashingPortPayload instances spanning CommitMerkle, ExtractVerifiedSlice, VerifySliceProof, AnswerCustodyChallenge, AuditCustodyResponse, DigestBytes64, and ExpandXof, and a ResumeByKey payload.
/// Act: inspect idempotency_key, kind, envelope.input(), input_form, and operation_kind across all seven Fresh payloads and the ResumeByKey payload.
/// Assert: every Fresh payload projects its explicit StageIdempotencyKey, Fresh kind, Some(&HashingInput), matching HashingInputForm, and matching HashingOperationKind, while ResumeByKey projects ResumeByKey kind and None across all optional projections.
#[test]
fn envelope_and_payload_inspect_fresh_and_resume_by_key_metadata_across_all_operations() {
    // Arrange
    let fresh_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        correlation_id: Some([0x71_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x82_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_123_456_000),
    });
    let resume_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        correlation_id: Some([0x93_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xA4_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_654_321_000),
    });
    let default_byte_form = HashingByteInputForm {
        input_role: HashingByteInputRole::AsServedPlaintext,
        max_payload_bytes: 4_096,
    };
    let outboard_product = build_merkle_outboard_product(Default::default());
    let expected_outboard_form = MerkleOutboardForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let slice_range_product = build_hashing_slice_range_product(Default::default());
    let expected_slice_range_form = HashingSliceRangeForm {
        max_slice_bytes: 4_096,
    };
    let root_product = build_merkle_root_product(Default::default());
    let expected_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let slice_product = build_merkle_verified_slice_product(Default::default());
    let expected_slice_form = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let standalone_request = build_merkle_custody_challenge_product(Default::default());
    let expected_standalone_request_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let audit_pair = build_related_merkle_custody_challenge_pair(Default::default());
    let expected_pair_request_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let expected_pair_packet_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };

    let fresh_cases = [
        (
            "commit_merkle",
            "BRANCH-ENVELOPE-INSPECT-FRESH",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: Some(fresh_key),
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::CommitMerkle {
                        payload_bytes: build_hashing_byte_input_product(Default::default()),
                        verification_secret: None,
                    },
                )),
            }),
            HashingOperationKind::CommitMerkle,
            HashingInputForm::CommitMerkle {
                payload_bytes: default_byte_form,
                verification_secret: None,
            },
        ),
        (
            "extract_verified_slice",
            "BRANCH-ENVELOPE-INSPECT-FRESH",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: Some(fresh_key),
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::ExtractVerifiedSlice {
                        object_bytes: build_hashing_byte_input_product(Default::default()),
                        outboard: outboard_product,
                        slice_range: slice_range_product,
                        verification_secret: None,
                    },
                )),
            }),
            HashingOperationKind::ExtractVerifiedSlice,
            HashingInputForm::ExtractVerifiedSlice {
                object_bytes: default_byte_form,
                outboard: expected_outboard_form,
                slice_range: expected_slice_range_form,
                verification_secret: None,
            },
        ),
        (
            "verify_slice_proof",
            "BRANCH-ENVELOPE-INSPECT-FRESH",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: Some(fresh_key),
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::VerifySliceProof {
                        expected_root: root_product,
                        candidate_slice: slice_product,
                        verification_secret: None,
                    },
                )),
            }),
            HashingOperationKind::VerifySliceProof,
            HashingInputForm::VerifySliceProof {
                expected_root: expected_root_form,
                candidate_slice: expected_slice_form,
                verification_secret: None,
            },
        ),
        (
            "answer_custody_challenge",
            "BRANCH-ENVELOPE-INSPECT-FRESH",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: Some(fresh_key),
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::AnswerCustodyChallenge {
                        object_bytes: build_hashing_byte_input_product(Default::default()),
                        outboard: None,
                        challenge_request: standalone_request,
                        verification_secret: None,
                    },
                )),
            }),
            HashingOperationKind::AnswerCustodyChallenge,
            HashingInputForm::AnswerCustodyChallenge {
                object_bytes: default_byte_form,
                outboard: None,
                challenge_request: expected_standalone_request_form,
                verification_secret: None,
            },
        ),
        (
            "audit_custody_response",
            "BRANCH-ENVELOPE-INSPECT-FRESH",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: Some(fresh_key),
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::AuditCustodyResponse {
                        challenge_request: audit_pair.request,
                        audit_packet: audit_pair.audit_packet,
                        verification_secret: None,
                    },
                )),
            }),
            HashingOperationKind::AuditCustodyResponse,
            HashingInputForm::AuditCustodyResponse {
                challenge_request: expected_pair_request_form,
                audit_packet: expected_pair_packet_form,
                verification_secret: None,
            },
        ),
        (
            "digest_bytes64",
            "BRANCH-ENVELOPE-INSPECT-FRESH",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: Some(fresh_key),
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(
                            build_hashing_byte_input_product(Default::default()),
                        ),
                    },
                )),
            }),
            HashingOperationKind::DigestBytes64,
            HashingInputForm::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceForm::PublicBytes(default_byte_form),
            },
        ),
        (
            "expand_xof",
            "BRANCH-ENVELOPE-INSPECT-FRESH",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: Some(fresh_key),
                envelope: Some(HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(
                        build_hashing_byte_input_product(Default::default()),
                    ),
                })),
            }),
            HashingOperationKind::ExpandXof,
            HashingInputForm::ExpandXof {
                public_prefix: None,
                source: HashingDigestSourceForm::PublicBytes(default_byte_form),
            },
        ),
    ];

    let resume_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(resume_key),
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });

    // Act
    let resume_projected = (
        resume_payload.idempotency_key(),
        resume_payload.kind(),
        resume_payload.envelope.kind(),
        resume_payload.envelope.input().is_some(),
        resume_payload.input_form(),
        resume_payload.envelope.input_form(),
        resume_payload.operation_kind(),
        resume_payload.envelope.operation_kind(),
        resume_payload.single_use_input_descriptor(),
        resume_payload.envelope.single_use_input_descriptor(),
    );

    // Assert
    assert_eq!(fresh_cases.len(), HashingOperationKind::ALL.len());
    for (case_name, branch_tag, payload, expected_op, expected_form) in &fresh_cases {
        assert_eq!(
            payload.idempotency_key(),
            fresh_key,
            "case: {case_name} ({branch_tag})"
        );
        assert_eq!(
            payload.kind(),
            HashingInvocationKind::Fresh,
            "case: {case_name} ({branch_tag})"
        );
        assert_eq!(
            payload.envelope.kind(),
            HashingInvocationKind::Fresh,
            "case: {case_name} ({branch_tag})"
        );
        assert!(
            payload.envelope.input().is_some(),
            "case: {case_name} ({branch_tag}) must borrow Some(&HashingInput)"
        );
        assert_eq!(
            payload.input_form(),
            Some(*expected_form),
            "case: {case_name} ({branch_tag})"
        );
        assert_eq!(
            payload.envelope.input_form(),
            Some(*expected_form),
            "case: {case_name} ({branch_tag})"
        );
        assert_eq!(
            payload.operation_kind(),
            Some(*expected_op),
            "case: {case_name} ({branch_tag})"
        );
        assert_eq!(
            payload.envelope.operation_kind(),
            Some(*expected_op),
            "case: {case_name} ({branch_tag})"
        );
    }
    assert_eq!(
        resume_projected,
        (
            resume_key,
            HashingInvocationKind::ResumeByKey,
            HashingInvocationKind::ResumeByKey,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    );
} // envelope_and_payload_inspect_fresh_and_resume_by_key_metadata_across_all_operations

/// Covers: CR-02, BRANCH-ENVELOPE-INSPECT-RESUME-BY-KEY, BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-PRESENT, BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE
/// Contract: single_use_input_descriptor on HashingInvocationEnvelope and HashingPortPayload projects Some(SingleUseFormDescriptor) on Fresh DigestBytes64 and ExpandXof payloads holding SingleUseMaterial without consuming custody, and None on ResumeByKey, Merkle/slice/custody Fresh operations, and DigestBytes64 or ExpandXof holding PublicBytes or SecretMaterial.
/// Arrange: distinct AssetScoped and PublicUnscoped SingleUseFormDescriptor instances carried inside DigestBytes64 and ExpandXof SingleUseMaterial payloads, alongside CommitMerkle, ExtractVerifiedSlice, VerifySliceProof, AnswerCustodyChallenge, AuditCustodyResponse, PublicBytes and SecretMaterial DigestBytes64/ExpandXof, and ResumeByKey payloads.
/// Act: evaluate single_use_input_descriptor on both HashingPortPayload and HashingInvocationEnvelope across all twelve cases.
/// Assert: the two SingleUseMaterial cases return Some(expected_descriptor) and all ten non-single-use or ResumeByKey cases return None.
#[test]
fn envelope_and_payload_project_single_use_input_descriptor_only_on_single_use_digest_and_xof_sources()
 {
    // Arrange
    let digest_su_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 24,
        },
    };
    let xof_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 20,
    };
    let audit_pair = build_related_merkle_custody_challenge_pair(Default::default());
    let cases = [
        (
            "digest_single_use",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-PRESENT",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::SingleUseMaterial(
                            build_hashing_single_use_input_product(
                                HashingSingleUseInputProductConstructorParamsOverrides {
                                    form: Some(HashingSingleUseInputForm {
                                        single_use_form: digest_su_form,
                                    }),
                                    view: None,
                                },
                            ),
                        ),
                    },
                )),
            }),
            Some(digest_su_form),
        ),
        (
            "expand_xof_single_use",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-PRESENT",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(
                        build_hashing_single_use_input_product(
                            HashingSingleUseInputProductConstructorParamsOverrides {
                                form: Some(HashingSingleUseInputForm {
                                    single_use_form: xof_su_form,
                                }),
                                view: None,
                            },
                        ),
                    ),
                })),
            }),
            Some(xof_su_form),
        ),
        (
            "digest_public_bytes",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(
                            build_hashing_byte_input_product(Default::default()),
                        ),
                    },
                )),
            }),
            None,
        ),
        (
            "digest_secret_material",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::SecretMaterial(
                            build_hashing_secret_input_product(Default::default()),
                        ),
                    },
                )),
            }),
            None,
        ),
        (
            "expand_xof_public_bytes",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(
                        build_hashing_byte_input_product(Default::default()),
                    ),
                })),
            }),
            None,
        ),
        (
            "expand_xof_secret_material",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SecretMaterial(
                        build_hashing_secret_input_product(Default::default()),
                    ),
                })),
            }),
            None,
        ),
        (
            "commit_merkle",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::CommitMerkle {
                        payload_bytes: build_hashing_byte_input_product(Default::default()),
                        verification_secret: None,
                    },
                )),
            }),
            None,
        ),
        (
            "extract_verified_slice",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::ExtractVerifiedSlice {
                        object_bytes: build_hashing_byte_input_product(Default::default()),
                        outboard: build_merkle_outboard_product(Default::default()),
                        slice_range: build_hashing_slice_range_product(Default::default()),
                        verification_secret: None,
                    },
                )),
            }),
            None,
        ),
        (
            "verify_slice_proof",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::VerifySliceProof {
                        expected_root: build_merkle_root_product(Default::default()),
                        candidate_slice: build_merkle_verified_slice_product(Default::default()),
                        verification_secret: None,
                    },
                )),
            }),
            None,
        ),
        (
            "answer_custody_challenge",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::AnswerCustodyChallenge {
                        object_bytes: build_hashing_byte_input_product(Default::default()),
                        outboard: None,
                        challenge_request: build_merkle_custody_challenge_product(
                            Default::default(),
                        ),
                        verification_secret: None,
                    },
                )),
            }),
            None,
        ),
        (
            "audit_custody_response",
            "BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::Fresh(
                    HashingInput::AuditCustodyResponse {
                        challenge_request: audit_pair.request,
                        audit_packet: audit_pair.audit_packet,
                        verification_secret: None,
                    },
                )),
            }),
            None,
        ),
        (
            "resume_by_key",
            "BRANCH-ENVELOPE-INSPECT-RESUME-BY-KEY",
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::ResumeByKey),
            }),
            None,
        ),
    ];

    // Act
    struct EvaluatedDescriptorCase<'a> {
        case_name: &'a str,
        branch_tag: &'a str,
        payload_actual: Option<SingleUseFormDescriptor>,
        envelope_actual: Option<SingleUseFormDescriptor>,
        expected: Option<SingleUseFormDescriptor>,
    }

    let evaluated = cases
        .each_ref()
        .map(
            |(case_name, branch_tag, payload, expected)| EvaluatedDescriptorCase {
                case_name,
                branch_tag,
                payload_actual: payload.single_use_input_descriptor(),
                envelope_actual: payload.envelope.single_use_input_descriptor(),
                expected: *expected,
            },
        );

    // Assert
    for case in evaluated {
        assert_eq!(
            case.payload_actual, case.expected,
            "payload case: {} ({})",
            case.case_name, case.branch_tag
        );
        assert_eq!(
            case.envelope_actual, case.expected,
            "envelope case: {} ({})",
            case.case_name, case.branch_tag
        );
    }
} // envelope_and_payload_project_single_use_input_descriptor_only_on_single_use_digest_and_xof_sources
