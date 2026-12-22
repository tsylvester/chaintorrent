//! Unit tests proving outer `PartialEq` matching and mismatch detection for [`super::InstallStageError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::single_use_wrapper::build_public_single_use_wrapper;

use crate::declaration::{InstallOperationKind, InstallStageInputSlot};

use super::interface::{
    InstallStageDisposition, InstallStageRefusalDetail, UnconsumedInstallStageInputs,
};
use super::mock::{
    InstallStageErrorOverrides, TestInstallStageMemberErrorOverrides,
    UnconsumedInstallStageInputEntryOverrides, build_install_stage_error,
    build_test_install_stage_member_error, build_unconsumed_install_stage_input_entry,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct AlternateMemberError;

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("alternate member error")
    }
}

impl Error for AlternateMemberError {}

/// Covers: XA-04, BRANCH-ERROR-EQUALITY-MATCH
/// Contract: outer `PartialEq` returns `true` when disposition, operation, checkpoint, cause arm (including `RefusalDetail` value or both `MemberSource`), and `unconsumed_input_forms()` match identically even across distinct opaque member sources.
/// Arrange: two `MemberSource` errors with identical outer metadata and form descriptors but distinct member-source types/codes, plus two matching `RefusalDetail` errors.
/// Act: compare each pair via `==`.
/// Assert: both pairs compare equal.
#[test]
fn error_equality_matches_identical_outer_fields_regardless_of_opaque_member_payload() {
    // Arrange
    let member_left = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        member_source: Some(Box::new(build_test_install_stage_member_error(
            TestInstallStageMemberErrorOverrides {
                code: Some(1_u32),
                detail: Some(String::from("left")),
            },
        ))),
        ..Default::default()
    });
    let member_right = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        member_source: Some(Box::new(AlternateMemberError)),
        ..Default::default()
    });
    let refusal_left = build_install_stage_error(InstallStageErrorOverrides {
        refusal_detail: Some(InstallStageRefusalDetail::KeyPayloadMismatch),
        ..Default::default()
    });
    let refusal_right = build_install_stage_error(InstallStageErrorOverrides {
        refusal_detail: Some(InstallStageRefusalDetail::KeyPayloadMismatch),
        ..Default::default()
    });

    // Act
    let members_equal = member_left == member_right;
    let refusals_equal = refusal_left == refusal_right;

    // Assert
    assert!(members_equal);
    assert!(refusals_equal);
} // error_equality_matches_identical_outer_fields_regardless_of_opaque_member_payload

/// Covers: XA-04, BRANCH-ERROR-EQUALITY-MISMATCH
/// Contract: outer `PartialEq` returns `false` whenever `disposition`, `operation`, `checkpoint`, cause arm, `InstallStageRefusalDetail`, or `unconsumed_input_forms()` differs.
/// Arrange: a baseline `PreEffectFailure` member-source error and variants differing in one compared field at a time, plus two distinct `RefusalDetail` errors.
/// Act: evaluate `==` across each mismatched pair.
/// Assert: every mismatched pair returns `false`.
#[test]
fn error_equality_detects_mismatches_across_every_compared_outer_field() {
    // Arrange
    let baseline = build_install_stage_error(InstallStageErrorOverrides::default());
    let diff_disposition = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::ValueRefusal),
        ..Default::default()
    });
    let diff_operation = build_install_stage_error(InstallStageErrorOverrides {
        operation: Some(Some(InstallOperationKind::Repair)),
        ..Default::default()
    });
    let diff_checkpoint = build_install_stage_error(InstallStageErrorOverrides {
        checkpoint: Some(None),
        ..Default::default()
    });
    let diff_cause_arm = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        refusal_detail: Some(InstallStageRefusalDetail::LiveLeaseConflict),
        ..Default::default()
    });
    let diff_forms = build_install_stage_error(InstallStageErrorOverrides {
        unconsumed_inputs: Some(UnconsumedInstallStageInputs::single(
            build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
                slot: Some(InstallStageInputSlot::ArtifactBundle),
                input: Some(build_public_single_use_wrapper(Default::default())),
            }),
        )),
        ..Default::default()
    });
    let refusal_a = build_install_stage_error(InstallStageErrorOverrides {
        refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::ArtifactBundle,
        }),
        ..Default::default()
    });
    let refusal_b = build_install_stage_error(InstallStageErrorOverrides {
        refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::ConsentRecord,
        }),
        ..Default::default()
    });

    // Act
    let matches_disposition = baseline == diff_disposition;
    let matches_operation = baseline == diff_operation;
    let matches_checkpoint = baseline == diff_checkpoint;
    let matches_cause_arm = baseline == diff_cause_arm;
    let matches_forms = baseline == diff_forms;
    let matches_refusal_detail = refusal_a == refusal_b;

    // Assert
    assert!(!matches_disposition);
    assert!(!matches_operation);
    assert!(!matches_checkpoint);
    assert!(!matches_cause_arm);
    assert!(!matches_forms);
    assert!(!matches_refusal_detail);
} // error_equality_detects_mismatches_across_every_compared_outer_field
