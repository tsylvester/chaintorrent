//! Unit tests proving `21`-variant [`HashingSlotForm`] canonical `kind_name` spellings and secret-free `Display`
//! rendering for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm, MerkleVerificationSecretFormOverrides, MerkleVerifiedSliceForm,
    build_merkle_verification_secret_form,
};

use crate::declaration::{
    HashingByteInputFormOverrides, HashingByteInputRole, HashingBytes64DigestFormOverrides,
    HashingCustodyAuditOutcomeFormOverrides, HashingCustomizationMode, HashingInputForm,
    HashingOutputForm, HashingSecretInputFormOverrides, HashingSecretXofOutputFormOverrides,
    HashingSecurityTier, HashingSingleUseInputFormOverrides, HashingSliceRangeFormOverrides,
    HashingVerifiedBytesForm, HashingXofOutputFormOverrides, build_hashing_byte_input_form,
    build_hashing_bytes64_digest_form, build_hashing_custody_audit_outcome_form,
    build_hashing_digest_output_form, build_hashing_digest_source_form,
    build_hashing_secret_input_form, build_hashing_secret_xof_output_form,
    build_hashing_single_use_input_form, build_hashing_slice_range_form,
    build_hashing_verified_bytes_form, build_hashing_xof_output_envelope_form,
    build_hashing_xof_output_form,
};

use super::HashingSlotForm;

/// Covers: CR-02, BRANCH-SLOT-FORM-KIND-AND-SECRET-FREE-DISPLAY
/// Contract: HashingSlotForm maps all 21 closed variants to distinct canonical snake-case kind_name spellings and formats "<kind_name>(<descriptor>)" from non-secret descriptor metadata alone.
/// Arrange: a 21-row table spanning all 14 single-family declaration forms, all 5 Merkle commitment forms, SecretFormDescriptor, and SingleUseFormDescriptor with independent expected kind spellings and non-secret metadata substrings.
/// Act: evaluate kind_name() and format!("{form}") across all 21 rows.
/// Assert: all 21 kind_name spellings match their independent literals and are pairwise distinct, and every Display summary formats "<kind_name>(...)" carrying the expected non-secret descriptor metadata.
#[test]
fn slot_form_projects_distinct_kind_names_and_secret_free_display_across_all_21_variants() {
    // Arrange
    let secret_desc = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 48,
    };
    let single_use_desc = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        },
    };
    let cases = [
        (
            HashingSlotForm::StageInput(HashingInputForm::VerifySliceProof {
                expected_root: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verification_secret: None,
            }),
            "stage_input",
            "verify_slice_proof",
        ),
        (
            HashingSlotForm::StageOutput(HashingOutputForm::VerifySliceProof {
                verified_bytes: HashingVerifiedBytesForm::PlaintextPublic {
                    max_slice_bytes: 2_048,
                },
            }),
            "stage_output",
            "verify_slice_proof",
        ),
        (
            HashingSlotForm::ByteInput(build_hashing_byte_input_form(
                HashingByteInputFormOverrides {
                    input_role: Some(HashingByteInputRole::HeaderSidecar),
                    max_payload_bytes: Some(8_192),
                },
            )),
            "byte_input",
            "role=header_sidecar, max_payload_bytes=8192B",
        ),
        (
            HashingSlotForm::SecretInput(build_hashing_secret_input_form(
                HashingSecretInputFormOverrides {
                    secret_form: Some(secret_desc),
                },
            )),
            "secret_input",
            "publisher_derivation_seed:custody_protected:48B",
        ),
        (
            HashingSlotForm::SingleUseInput(build_hashing_single_use_input_form(
                HashingSingleUseInputFormOverrides {
                    single_use_form: Some(single_use_desc),
                },
            )),
            "single_use_input",
            "asset_scope:entropy_draw:memory_only:32B",
        ),
        (
            HashingSlotForm::SliceRange(build_hashing_slice_range_form(
                HashingSliceRangeFormOverrides {
                    max_slice_bytes: Some(16_384),
                },
            )),
            "slice_range",
            "16384B",
        ),
        (
            HashingSlotForm::DigestSource(build_hashing_digest_source_form(Default::default())),
            "digest_source",
            "as_served_plaintext",
        ),
        (
            HashingSlotForm::VerifiedBytes(build_hashing_verified_bytes_form(Default::default())),
            "verified_bytes",
            "ct_merkle_512_4k_v1",
        ),
        (
            HashingSlotForm::CustodyAuditOutcome(build_hashing_custody_audit_outcome_form(
                HashingCustodyAuditOutcomeFormOverrides {
                    scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                },
            )),
            "custody_audit_outcome",
            "blake3_bao_1k",
        ),
        (
            HashingSlotForm::Bytes64Digest(build_hashing_bytes64_digest_form(
                HashingBytes64DigestFormOverrides {
                    security_tier: Some(HashingSecurityTier::Classical128),
                    customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                },
            )),
            "bytes64_digest",
            "tier=classical_128, mode=domain_separated",
        ),
        (
            HashingSlotForm::XofOutput(build_hashing_xof_output_form(
                HashingXofOutputFormOverrides {
                    security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                    customization_mode: Some(HashingCustomizationMode::Uncustomized),
                    output_byte_length: Some(128),
                },
            )),
            "xof_output",
            "tier=post_quantum_category_5, mode=uncustomized, output_bytes=128B",
        ),
        (
            HashingSlotForm::SecretXofOutput(build_hashing_secret_xof_output_form(
                HashingSecretXofOutputFormOverrides {
                    security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                    customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                    output_secret_form: Some(secret_desc),
                },
            )),
            "secret_xof_output",
            "tier=post_quantum_category_5, mode=domain_separated, secret_form=publisher_derivation_seed:custody_protected:48B",
        ),
        (
            HashingSlotForm::DigestOutput(build_hashing_digest_output_form(Default::default())),
            "digest_output",
            "post_quantum_category_5",
        ),
        (
            HashingSlotForm::XofEnvelope(
                build_hashing_xof_output_envelope_form(Default::default()),
            ),
            "xof_envelope",
            "post_quantum_category_5",
        ),
        (
            HashingSlotForm::MerkleRoot(MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            "merkle_root",
            "claim_set",
        ),
        (
            HashingSlotForm::VerificationSecret(build_merkle_verification_secret_form(
                MerkleVerificationSecretFormOverrides {
                    scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                    codec_kind: Some(MerkleCodecKind::EvmAbi),
                },
            )),
            "verification_secret",
            "scheme=blake3_bao_1k, codec=evm_abi",
        ),
        (
            HashingSlotForm::MerkleOutboard(MerkleOutboardForm::Sidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            "merkle_outboard",
            "sidecar",
        ),
        (
            HashingSlotForm::MerkleVerifiedSlice(MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            "merkle_verified_slice",
            "ciphertext",
        ),
        (
            HashingSlotForm::MerkleCustodyChallenge(MerkleCustodyChallengeForm::AuditPacket {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            "merkle_custody_challenge",
            "audit_packet",
        ),
        (
            HashingSlotForm::SecretWrapperDescriptor(secret_desc),
            "secret_wrapper_descriptor",
            "publisher_derivation_seed:custody_protected:48B",
        ),
        (
            HashingSlotForm::SingleUseWrapperDescriptor(single_use_desc),
            "single_use_wrapper_descriptor",
            "asset_scope:entropy_draw:memory_only:32B",
        ),
    ];

    // Act
    let distinct_kinds: BTreeSet<&'static str> =
        cases.iter().map(|(form, ..)| form.kind_name()).collect();

    // Assert
    assert_eq!(cases.len(), 21);
    assert_eq!(distinct_kinds.len(), 21);
    for (form, expected_kind, expected_fragment) in cases {
        let rendered = format!("{form}");
        let expected_prefix = format!("{expected_kind}(");
        assert_eq!(form.kind_name(), expected_kind);
        assert!(
            rendered.starts_with(&expected_prefix),
            "expected {rendered} to start with {expected_prefix}"
        );
        assert!(
            rendered.ends_with(')'),
            "expected {rendered} to end with ')'"
        );
        assert!(
            rendered.contains(expected_fragment),
            "expected {rendered} to contain {expected_fragment}"
        );
    }
} // slot_form_projects_distinct_kind_names_and_secret_free_display_across_all_21_variants
