//! Unit tests proving secret-free `std::fmt::Debug` formatting across all engine payloads and success returns for
//! [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MerkleCustodyChallengeAuditPacketViewOverrides,
    MerkleCustodyChallengeRequestViewOverrides, MerkleVerifiedSliceViewOverrides,
    build_ct_merkle_512_root, build_merkle_custody_challenge_audit_packet_view,
    build_merkle_custody_challenge_request_view, build_merkle_verified_slice_view,
};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleSpongeMode,
};

use super::interface::{
    CtMerkleDigestBytes64Output, CtMerkleExpandXofOutput, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};
use super::mock::{
    CtMerkleAnswerChallengePayloadOverrides, CtMerkleAuditChallengePayloadOverrides,
    CtMerkleBuildOutboardPayloadOverrides, CtMerkleDigestBytes64PayloadOverrides,
    CtMerkleExpandXofPayloadOverrides, CtMerkleExtractSlicePayloadOverrides,
    CtMerkleVerifyOutboardPayloadOverrides, CtMerkleVerifySlicePayloadOverrides,
    build_ct_merkle_answer_challenge_payload, build_ct_merkle_audit_challenge_payload,
    build_ct_merkle_build_outboard_payload, build_ct_merkle_digest_bytes64_payload,
    build_ct_merkle_expand_xof_payload, build_ct_merkle_extract_slice_payload,
    build_ct_merkle_verify_outboard_payload, build_ct_merkle_verify_slice_payload,
};
use super::mock_outputs::{
    CtMerkleAuditedChallengeSummaryOverrides, CtMerkleBuiltOutboardOverrides,
    CtMerkleExtractedSliceOverrides, CtMerkleVerifiedOutboardSummaryOverrides,
    CtMerkleVerifiedSliceSummaryOverrides, build_ct_merkle_audited_challenge_summary,
    build_ct_merkle_built_outboard, build_ct_merkle_extracted_slice,
    build_ct_merkle_verified_outboard_summary, build_ct_merkle_verified_slice_summary,
};

/// Covers: CR-02@v2, CR-11, EC-02, SW-04, BRANCH-DIAGNOSTICS-SECRET-FREE
/// Contract: Debug formatting of all engine payload structs, ExecuteCtMerkleTreeEnginePayload, CtMerkleDigestBytes64Output, CtMerkleExpandXofOutput, and ExecuteCtMerkleTreeEngineSuccessReturn emits closed identifiers, SecretFormDescriptor summaries, roots, and counts while omitting all raw object, input, verification-secret, and SecretWrapper bytes.
/// Arrange: canary ASCII bytes inside verification_secret, object_bytes, input_bytes, slice_bytes, leaf_bytes, and SecretWrapped digest/XOF outputs across all payload and success-return types.
/// Act: format each payload and success-return value with format!("{:?}").
/// Assert: zero formatted strings contain any raw canary substring or canary byte sequence, while closed identifiers and SecretFormDescriptor metadata appear.
#[test]
fn engine_payload_and_return_debug_formatting_never_leaks_secret_or_raw_payload_bytes() {
    // Arrange
    let secret_canary = *b"TOP_SECRET_VERIFICATION_KEY_0001";
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        secret_bytes: Some(secret_canary.to_vec()),
    });
    let digest_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: CT_MERKLE_CHAINING_VALUE_BYTES,
        }),
        secret_bytes: Some(vec![b'Q'; CT_MERKLE_CHAINING_VALUE_BYTES]),
    });
    let xof_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 48,
        }),
        secret_bytes: Some(vec![b'W'; 48]),
    });
    let object_canary = b"SENSITIVE_PLAINTEXT_OBJECT_PAYLOAD_CANARY";
    let input_canary = b"SENSITIVE_SPONGE_INPUT_MATERIAL_CANARY";
    let outboard_bytes = [u64::try_from(object_canary.len())
        .expect("len fits u64")
        .to_le_bytes()
        .as_slice()]
    .concat();
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let slice_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        total_byte_length: Some(u64::try_from(object_canary.len()).expect("len fits u64")),
        slice_bytes: Some(object_canary.to_vec()),
        ..Default::default()
    });
    let request = build_merkle_custody_challenge_request_view(
        MerkleCustodyChallengeRequestViewOverrides::default(),
    );
    let audit_packet = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            leaf_bytes: Some(object_canary.to_vec()),
            ..Default::default()
        },
    );
    let payloads = [
        ExecuteCtMerkleTreeEnginePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            Some(&secret),
            object_canary,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            Some(&secret),
            object_canary,
            &outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                expected_root: Some(root),
                ..Default::default()
            },
        )),
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            Some(&secret),
            object_canary,
            &outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(root),
                ..Default::default()
            },
        )),
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            Some(&secret),
            &slice_view,
            CtMerkleVerifySlicePayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(
            build_ct_merkle_answer_challenge_payload(
                Some(&secret),
                &request,
                object_canary,
                &outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
        ),
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            Some(&secret),
            &request,
            &audit_packet,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(build_ct_merkle_digest_bytes64_payload(
            b"ct-domain",
            input_canary,
            CtMerkleDigestBytes64PayloadOverrides {
                sponge_mode: Some(CtMerkleSpongeMode::DomainSeparatedCshake256),
                ..Default::default()
            },
        )),
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
            b"",
            input_canary,
            CtMerkleExpandXofPayloadOverrides::default(),
        )),
    ];
    let returns = [
        ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(build_ct_merkle_built_outboard(
            CtMerkleBuiltOutboardOverrides::default(),
        )),
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(
            build_ct_merkle_verified_outboard_summary(
                CtMerkleVerifiedOutboardSummaryOverrides::default(),
            ),
        ),
        ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(build_ct_merkle_extracted_slice(
            CtMerkleExtractedSliceOverrides {
                slice_bytes: Some(object_canary.to_vec()),
                ..Default::default()
            },
        )),
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
            build_ct_merkle_verified_slice_summary(CtMerkleVerifiedSliceSummaryOverrides::default()),
        ),
        ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(audit_packet.clone()),
        ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(
            build_ct_merkle_audited_challenge_summary(
                CtMerkleAuditedChallengeSummaryOverrides::default(),
            ),
        ),
        ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
            CtMerkleDigestBytes64Output::SecretWrapped(digest_secret),
        ),
        ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(
            CtMerkleExpandXofOutput::SecretWrapped(xof_secret),
        ),
    ];

    // Act
    let rendered_payloads: Vec<String> = payloads.iter().map(|p| format!("{p:?}")).collect();
    let rendered_returns: Vec<String> = returns.iter().map(|r| format!("{r:?}")).collect();

    // Assert
    for rendered in rendered_payloads.iter().chain(rendered_returns.iter()) {
        assert!(!rendered.contains("TOP_SECRET_VERIFICATION_KEY_0001"));
        assert!(!rendered.contains("SENSITIVE_PLAINTEXT_OBJECT_PAYLOAD_CANARY"));
        assert!(!rendered.contains("SENSITIVE_SPONGE_INPUT_MATERIAL_CANARY"));
        assert!(!rendered.contains("84, 79, 80, 95, 83"));
        assert!(!rendered.contains("81, 81, 81, 81"));
        assert!(!rendered.contains("87, 87, 87, 87"));
    }
    assert!(rendered_payloads[0].contains("KeyedKmac256_512"));
    assert!(rendered_payloads[0].contains("VerificationSecret"));
    assert!(rendered_returns[6].contains("DerivedKeyMaterial"));
    assert!(rendered_returns[7].contains("EntropyDraw"));
} // engine_payload_and_return_debug_formatting_never_leaks_secret_or_raw_payload_bytes
