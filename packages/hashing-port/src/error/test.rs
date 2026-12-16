//! Unit tests proving closed failure-disposition ordering and projections, receipt-slot and 21-variant slot-form
//! metadata and secret-free `Display`, and recoverable refusal-detail lifting for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm, MerkleVerifiedSliceForm, build_merkle_verification_secret_form,
};

use crate::declaration::{
    HashingByteInputFormOverrides, HashingByteInputRole, HashingIdentifier, HashingInputSlot,
    HashingOperationKind, build_hashing_byte_input_form, build_hashing_bytes64_digest_form,
    build_hashing_custody_audit_outcome_form, build_hashing_digest_output_form,
    build_hashing_digest_source_form, build_hashing_input_form, build_hashing_output_form,
    build_hashing_secret_input_form, build_hashing_secret_xof_output_form,
    build_hashing_single_use_input_form, build_hashing_slice_range_form,
    build_hashing_verified_bytes_form, build_hashing_xof_output_envelope_form,
    build_hashing_xof_output_form,
};

use super::{
    HashingDisposition, HashingPostCustodyDisposition, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingRefusalDetail,
    HashingSlotForm,
};

/// Covers: CR-02, BRANCH-CLOSED-SET-ORDER
/// Contract: HashingDisposition::ALL, HashingRecoverableDisposition::ALL, and HashingPostCustodyDisposition::ALL ascend strictly under Ord and nonzero wire_code and match BTreeSet iteration order.
/// Arrange: reversed slices of HashingDisposition::ALL, HashingRecoverableDisposition::ALL, and HashingPostCustodyDisposition::ALL.
/// Act: compare adjacent pairs and wire_code sequences and collect reversed slices into BTreeSet instances.
/// Assert: every adjacent pair satisfies left < right and left.wire_code() < right.wire_code() with 0_u8 reserved, and each BTreeSet iterates in exact ALL order.
#[test]
fn closed_disposition_sets_ascend_in_ord_all_wire_code_and_btreeset() {
    // Arrange
    let mut reversed_dispositions = HashingDisposition::ALL;
    reversed_dispositions.reverse();
    let mut reversed_recoverable = HashingRecoverableDisposition::ALL;
    reversed_recoverable.reverse();
    let mut reversed_post_custody = HashingPostCustodyDisposition::ALL;
    reversed_post_custody.reverse();

    // Act
    let disposition_set: BTreeSet<HashingDisposition> = reversed_dispositions.into_iter().collect();
    let recoverable_set: BTreeSet<HashingRecoverableDisposition> =
        reversed_recoverable.into_iter().collect();
    let post_custody_set: BTreeSet<HashingPostCustodyDisposition> =
        reversed_post_custody.into_iter().collect();

    // Assert
    for pair in HashingDisposition::ALL.windows(2) {
        assert_ne!(pair[0].wire_code(), 0_u8);
        assert_ne!(pair[1].wire_code(), 0_u8);
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in HashingRecoverableDisposition::ALL.windows(2) {
        assert_ne!(pair[0].wire_code(), 0_u8);
        assert_ne!(pair[1].wire_code(), 0_u8);
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in HashingPostCustodyDisposition::ALL.windows(2) {
        assert_ne!(pair[0].wire_code(), 0_u8);
        assert_ne!(pair[1].wire_code(), 0_u8);
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(
        disposition_set.into_iter().collect::<Vec<_>>(),
        HashingDisposition::ALL.to_vec()
    );
    assert_eq!(
        recoverable_set.into_iter().collect::<Vec<_>>(),
        HashingRecoverableDisposition::ALL.to_vec()
    );
    assert_eq!(
        post_custody_set.into_iter().collect::<Vec<_>>(),
        HashingPostCustodyDisposition::ALL.to_vec()
    );
} // closed_disposition_sets_ascend_in_ord_all_wire_code_and_btreeset

/// Covers: CR-02, BRANCH-CLOSED-SET-ORDER
/// Contract: HashingReceiptSlot and HashingSlotForm derive total Ord ordering strictly ascending across declared variants and across carried descriptor fields within each variant.
/// Arrange: one sample of each HashingReceiptSlot variant, same-variant HashingReceiptSlot pairs differing in carried field, one sample of each of the 21 HashingSlotForm variants in declared order, and same-variant HashingSlotForm pairs differing in a single field.
/// Act: evaluate Ord comparisons across variant sequences, same-variant field variations, and reversed BTreeSet insertion.
/// Assert: declared variant sequences are strictly ascending, same-variant comparisons order by carried field, and BTreeSet iteration matches the 21-variant declared order.
#[test]
fn receipt_slot_and_slot_form_order_by_variant_then_carried_fields() {
    // Arrange
    let receipt_variants = [
        HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes),
        HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::CommitMerkle),
        HashingReceiptSlot::StageOutputEnvelope(HashingOperationKind::CommitMerkle),
    ];
    let lower_input_slot = HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes);
    let higher_input_slot = HashingReceiptSlot::InputSlot(HashingInputSlot::DigestSource);
    let lower_stage_slot =
        HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::CommitMerkle);
    let higher_stage_slot = HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::ExpandXof);

    let ordered_slot_forms = [
        HashingSlotForm::StageInput(build_hashing_input_form(Default::default())),
        HashingSlotForm::StageOutput(build_hashing_output_form(Default::default())),
        HashingSlotForm::ByteInput(build_hashing_byte_input_form(Default::default())),
        HashingSlotForm::SecretInput(build_hashing_secret_input_form(Default::default())),
        HashingSlotForm::SingleUseInput(build_hashing_single_use_input_form(Default::default())),
        HashingSlotForm::SliceRange(build_hashing_slice_range_form(Default::default())),
        HashingSlotForm::DigestSource(build_hashing_digest_source_form(Default::default())),
        HashingSlotForm::VerifiedBytes(build_hashing_verified_bytes_form(Default::default())),
        HashingSlotForm::CustodyAuditOutcome(build_hashing_custody_audit_outcome_form(
            Default::default(),
        )),
        HashingSlotForm::Bytes64Digest(build_hashing_bytes64_digest_form(Default::default())),
        HashingSlotForm::XofOutput(build_hashing_xof_output_form(Default::default())),
        HashingSlotForm::SecretXofOutput(build_hashing_secret_xof_output_form(Default::default())),
        HashingSlotForm::DigestOutput(build_hashing_digest_output_form(Default::default())),
        HashingSlotForm::XofEnvelope(build_hashing_xof_output_envelope_form(Default::default())),
        HashingSlotForm::MerkleRoot(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        HashingSlotForm::VerificationSecret(build_merkle_verification_secret_form(
            Default::default(),
        )),
        HashingSlotForm::MerkleOutboard(MerkleOutboardForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        HashingSlotForm::MerkleVerifiedSlice(MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        HashingSlotForm::MerkleCustodyChallenge(MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        HashingSlotForm::SecretWrapperDescriptor(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        }),
        HashingSlotForm::SingleUseWrapperDescriptor(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        }),
    ];
    let lower_byte_form = HashingSlotForm::ByteInput(build_hashing_byte_input_form(
        HashingByteInputFormOverrides {
            input_role: Some(HashingByteInputRole::AsServedPlaintext),
            max_payload_bytes: Some(512),
        },
    ));
    let higher_byte_form = HashingSlotForm::ByteInput(build_hashing_byte_input_form(
        HashingByteInputFormOverrides {
            input_role: Some(HashingByteInputRole::AsServedPlaintext),
            max_payload_bytes: Some(1_024),
        },
    ));
    let mut reversed_forms = ordered_slot_forms;
    reversed_forms.reverse();

    // Act
    let ordered_set: BTreeSet<HashingSlotForm> = reversed_forms.into_iter().collect();

    // Assert
    for pair in receipt_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(lower_input_slot < higher_input_slot);
    assert!(lower_stage_slot < higher_stage_slot);
    for pair in ordered_slot_forms.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(lower_byte_form < higher_byte_form);
    assert_eq!(
        ordered_set.into_iter().collect::<Vec<_>>(),
        ordered_slot_forms.to_vec()
    );
} // receipt_slot_and_slot_form_order_by_variant_then_carried_fields

/// Covers: CR-02, BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: HashingDisposition maps each variant to its canonical snake-case spelling, nonzero wire code 1..=4, and pre-effect single-use recovery eligibility boolean.
/// Arrange: a 4-row table covering ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure with independent expected spellings, wire codes, and recovery flags.
/// Act: call name(), wire_code(), and admits_single_use_recovery() on each row's HashingDisposition.
/// Assert: every row matches its expected spelling, nonzero wire code, and recovery flag, and all four spellings and wire codes are distinct.
#[test]
fn hashing_disposition_projects_canonical_spellings_wire_codes_and_recovery_flags() {
    // Arrange
    let cases = [
        (
            "BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE + BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY (ValueRefusal)",
            HashingDisposition::ValueRefusal,
            "value_refusal",
            1_u8,
            true,
        ),
        (
            "BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE + BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY (PreEffectFailure)",
            HashingDisposition::PreEffectFailure,
            "pre_effect_failure",
            2_u8,
            true,
        ),
        (
            "BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE + BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY (SettledPostEffectFailure)",
            HashingDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8,
            false,
        ),
        (
            "BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE + BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY (AmbiguousInFlightFailure)",
            HashingDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8,
            false,
        ),
    ];

    // Act
    let names: BTreeSet<&'static str> = cases.iter().map(|(_, disp, ..)| disp.name()).collect();
    let codes: BTreeSet<u8> = cases.iter().map(|(_, disp, ..)| disp.wire_code()).collect();

    // Assert
    for (label, disposition, expected_name, expected_code, expected_admits) in cases {
        assert_eq!(disposition.name(), expected_name, "{label}");
        assert_eq!(disposition.wire_code(), expected_code, "{label}");
        assert_eq!(
            disposition.admits_single_use_recovery(),
            expected_admits,
            "{label}"
        );
    }
    assert_eq!(names.len(), 4);
    assert_eq!(codes.len(), 4);
    assert!(!codes.contains(&0_u8));
} // hashing_disposition_projects_canonical_spellings_wire_codes_and_recovery_flags

/// Covers: CR-02, BRANCH-RECOVERABLE-DISPOSITION-PROJECTION, BRANCH-POST-CUSTODY-DISPOSITION-PROJECTION
/// Contract: HashingRecoverableDisposition and HashingPostCustodyDisposition project distinct canonical spellings, nonzero wire codes 1..=2, and their corresponding HashingDisposition arms.
/// Arrange: 2-row tables for HashingRecoverableDisposition (ValueRefusal, PreEffectFailure) and HashingPostCustodyDisposition (SettledPostEffect, AmbiguousInFlight).
/// Act: call name(), wire_code(), and into_disposition() across every row of both partition enums.
/// Assert: recoverable dispositions project distinct canonical spellings and nonzero wire codes 1..=2 onto ValueRefusal/PreEffectFailure with admits_single_use_recovery() == true, and post-custody dispositions project distinct canonical spellings and nonzero wire codes 1..=2 onto SettledPostEffectFailure/AmbiguousInFlightFailure with admits_single_use_recovery() == false.
#[test]
fn recoverable_and_post_custody_dispositions_project_spellings_wire_codes_and_outer_dispositions() {
    // Arrange
    let recoverable_cases = [
        (
            "BRANCH-RECOVERABLE-DISPOSITION-PROJECTION (ValueRefusal)",
            HashingRecoverableDisposition::ValueRefusal,
            "value_refusal",
            1_u8,
            HashingDisposition::ValueRefusal,
        ),
        (
            "BRANCH-RECOVERABLE-DISPOSITION-PROJECTION (PreEffectFailure)",
            HashingRecoverableDisposition::PreEffectFailure,
            "pre_effect_failure",
            2_u8,
            HashingDisposition::PreEffectFailure,
        ),
    ];
    let post_custody_cases = [
        (
            "BRANCH-POST-CUSTODY-DISPOSITION-PROJECTION (SettledPostEffect)",
            HashingPostCustodyDisposition::SettledPostEffect,
            "settled_post_effect",
            1_u8,
            HashingDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-POST-CUSTODY-DISPOSITION-PROJECTION (AmbiguousInFlight)",
            HashingPostCustodyDisposition::AmbiguousInFlight,
            "ambiguous_in_flight",
            2_u8,
            HashingDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let recoverable_projected: Vec<(&'static str, u8, HashingDisposition)> = recoverable_cases
        .iter()
        .map(|(_, value, ..)| (value.name(), value.wire_code(), value.into_disposition()))
        .collect();
    let post_custody_projected: Vec<(&'static str, u8, HashingDisposition)> = post_custody_cases
        .iter()
        .map(|(_, value, ..)| (value.name(), value.wire_code(), value.into_disposition()))
        .collect();

    // Assert
    for (
        (label, _, expected_name, expected_code, expected_outer),
        (actual_name, actual_code, outer),
    ) in recoverable_cases.into_iter().zip(recoverable_projected)
    {
        assert_eq!(actual_name, expected_name, "{label}");
        assert_eq!(actual_code, expected_code, "{label}");
        assert_eq!(outer, expected_outer, "{label}");
        assert!(outer.admits_single_use_recovery(), "{label}");
    }
    for (
        (label, _, expected_name, expected_code, expected_outer),
        (actual_name, actual_code, outer),
    ) in post_custody_cases.into_iter().zip(post_custody_projected)
    {
        assert_eq!(actual_name, expected_name, "{label}");
        assert_eq!(actual_code, expected_code, "{label}");
        assert_eq!(outer, expected_outer, "{label}");
        assert!(!outer.admits_single_use_recovery(), "{label}");
    }
} // recoverable_and_post_custody_dispositions_project_spellings_wire_codes_and_outer_dispositions

/// Covers: CR-02, BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY
/// Contract: HashingReceiptSlot classifies input slots and stage input/output envelopes via kind_name, delegates target_name to HashingInputSlot::name or HashingOperationKind::name, and formats "<kind_name>:<target_name>" in Display.
/// Arrange: a 6-row table spanning InputSlot, StageInputEnvelope, and StageOutputEnvelope across distinct HashingInputSlot and HashingOperationKind values.
/// Act: evaluate kind_name(), target_name(), and format!("{slot}") on each row.
/// Assert: every row matches its independent expected kind spelling, target spelling, and colon-delimited Display text.
#[test]
fn receipt_slot_projects_kind_target_and_display_across_all_variants() {
    // Arrange
    let cases = [
        (
            "BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY (InputSlot PayloadBytes)",
            HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes),
            "input_slot",
            "payload_bytes",
            "input_slot:payload_bytes",
        ),
        (
            "BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY (InputSlot DigestSource)",
            HashingReceiptSlot::InputSlot(HashingInputSlot::DigestSource),
            "input_slot",
            "digest_source",
            "input_slot:digest_source",
        ),
        (
            "BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY (StageInputEnvelope VerifySliceProof)",
            HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::VerifySliceProof),
            "stage_input_envelope",
            "verify_slice_proof",
            "stage_input_envelope:verify_slice_proof",
        ),
        (
            "BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY (StageInputEnvelope ExpandXof)",
            HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::ExpandXof),
            "stage_input_envelope",
            "expand_xof",
            "stage_input_envelope:expand_xof",
        ),
        (
            "BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY (StageOutputEnvelope CommitMerkle)",
            HashingReceiptSlot::StageOutputEnvelope(HashingOperationKind::CommitMerkle),
            "stage_output_envelope",
            "commit_merkle",
            "stage_output_envelope:commit_merkle",
        ),
        (
            "BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY (StageOutputEnvelope AuditCustodyResponse)",
            HashingReceiptSlot::StageOutputEnvelope(HashingOperationKind::AuditCustodyResponse),
            "stage_output_envelope",
            "audit_custody_response",
            "stage_output_envelope:audit_custody_response",
        ),
    ];

    // Act
    let projected: Vec<(&'static str, &'static str, String)> = cases
        .iter()
        .map(|(_, slot, ..)| (slot.kind_name(), slot.target_name(), format!("{slot}")))
        .collect();

    // Assert
    for (
        (label, _, expected_kind, expected_target, expected_display),
        (actual_kind, actual_target, rendered),
    ) in cases.into_iter().zip(projected)
    {
        assert_eq!(actual_kind, expected_kind, "{label}");
        assert_eq!(actual_target, expected_target, "{label}");
        assert_eq!(rendered, expected_display, "{label}");
    }
} // receipt_slot_projects_kind_target_and_display_across_all_variants

/// Covers: CR-02, BRANCH-RECOVERABLE-REFUSAL-INTO-REFUSAL-DETAIL
/// Contract: HashingRecoverableRefusalDetail::into_refusal_detail lifts every closed pre-effect refusal variant into its matching HashingRefusalDetail variant without altering carried descriptors.
/// Arrange: a 5-row table covering ReceiptForm (with Some and None expected_form), UnselectedIdentifier, LiveLeaseConflict, and KeyPayloadMismatch.
/// Act: call into_refusal_detail() on each HashingRecoverableRefusalDetail row.
/// Assert: each lifted HashingRefusalDetail equals the exact expected outer refusal detail.
#[test]
fn recoverable_refusal_detail_lifts_into_hashing_refusal_detail_without_alteration() {
    // Arrange
    let slot = HashingReceiptSlot::InputSlot(HashingInputSlot::ExpectedRoot);
    let expected_slot_form = HashingSlotForm::MerkleRoot(MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    });
    let received_slot_form = HashingSlotForm::MerkleRoot(MerkleRootForm::ClaimSet {
        codec_kind: MerkleCodecKind::EvmAbi,
    });
    let cases = [
        (
            "BRANCH-RECOVERABLE-REFUSAL-INTO-REFUSAL-DETAIL (ReceiptForm Some)",
            HashingRecoverableRefusalDetail::ReceiptForm {
                slot,
                expected_form: Some(expected_slot_form),
                received_form: received_slot_form,
            },
            HashingRefusalDetail::ReceiptFormRefusal {
                slot,
                expected_form: Some(expected_slot_form),
                received_form: received_slot_form,
            },
        ),
        (
            "BRANCH-RECOVERABLE-REFUSAL-INTO-REFUSAL-DETAIL (ReceiptForm None)",
            HashingRecoverableRefusalDetail::ReceiptForm {
                slot,
                expected_form: None,
                received_form: received_slot_form,
            },
            HashingRefusalDetail::ReceiptFormRefusal {
                slot,
                expected_form: None,
                received_form: received_slot_form,
            },
        ),
        (
            "BRANCH-RECOVERABLE-REFUSAL-INTO-REFUSAL-DETAIL (UnselectedIdentifier)",
            HashingRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: HashingIdentifier::Blake3Bao,
            },
            HashingRefusalDetail::UnselectedIdentifier {
                identifier: HashingIdentifier::Blake3Bao,
            },
        ),
        (
            "BRANCH-RECOVERABLE-REFUSAL-INTO-REFUSAL-DETAIL (LiveLeaseConflict)",
            HashingRecoverableRefusalDetail::LiveLeaseConflict,
            HashingRefusalDetail::LiveLeaseConflict,
        ),
        (
            "BRANCH-RECOVERABLE-REFUSAL-INTO-REFUSAL-DETAIL (KeyPayloadMismatch)",
            HashingRecoverableRefusalDetail::KeyPayloadMismatch,
            HashingRefusalDetail::KeyPayloadMismatch,
        ),
    ];

    // Act
    let lifted_details: Vec<HashingRefusalDetail> = cases
        .iter()
        .map(|(_, recoverable, _)| recoverable.clone().into_refusal_detail())
        .collect();

    // Assert
    for ((label, _, expected_detail), actual_detail) in cases.into_iter().zip(lifted_details) {
        assert_eq!(actual_detail, expected_detail, "{label}");
    }
} // recoverable_refusal_detail_lifts_into_hashing_refusal_detail_without_alteration
