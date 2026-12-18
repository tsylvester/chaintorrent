//! Unit tests for closed-set ordering across the eight port identifier enums and [`super::FilesystemReceivedSlotDescriptors`], plus boundary name and wire-code admissions.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemHolderScope, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
};

use super::{
    CompensableRollbackMode, ContentAddressedArtifactKind, FilesystemAtomicWriteSettlement,
    FilesystemEntryKind, FilesystemMissingEntryPolicy, FilesystemPortDomain, FilesystemPortError,
    FilesystemReceivedSlotDescriptorsOverrides, ProvisionalBackupOutcome,
    RESERVED_STAGING_DIRECTORY_SEGMENT, StagingArtifactRole,
    build_filesystem_received_slot_descriptors,
};

fn assert_identifier_all_strictly_ordered<T>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(
        wire_fn(all[0]),
        1_u8,
        "{label}: wire codes must start at 1_u8"
    );
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must be strictly ascending under Ord: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "{label}: wire_code must ascend strictly over ALL: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
    for &member in all {
        assert!(
            seen_names.insert(name_fn(member)),
            "{label}: duplicate canonical spelling {}",
            name_fn(member)
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let iterated: Vec<T> = collected.into_iter().collect();
    assert_eq!(iterated, all, "{label}: BTreeSet order must equal ALL");
}

fn assert_identifier_round_trips<T>(
    rows: &[(T, &'static str, u8)],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    try_from_name_fn: fn(&str) -> Result<T, FilesystemPortError>,
    try_from_wire_fn: fn(u8) -> Result<T, FilesystemPortError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = FilesystemPortError>
        + TryFrom<u8, Error = FilesystemPortError>,
{
    for &(variant, spelling, code) in rows {
        assert_eq!(name_fn(variant), spelling);
        assert_eq!(wire_fn(variant), code);
        assert_eq!(try_from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(try_from_wire_fn(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: all eight parameterless port identifier enums order strictly by ALL and ascending wire_code starting at 1_u8, and FilesystemReceivedSlotDescriptors orders deterministically by its declared closed-set descriptor fields.
/// Arrange: ALL slices of all eight port identifier enums and single-field variations of FilesystemReceivedSlotDescriptors across all five descriptor fields.
/// Act: verify adjacent Ord and wire_code inequalities, reverse-inserted BTreeSet iteration order, and single-field comparisons on FilesystemReceivedSlotDescriptors.
/// Assert: RESERVED_STAGING_DIRECTORY_SEGMENT equals "tmp", all eight ALL slices match BTreeSet order, and each single-field variation of FilesystemReceivedSlotDescriptors orders by that field.
#[test]
fn closed_port_identifiers_and_received_slot_descriptors_order_canonically() {
    // Arrange
    let base_slots = build_filesystem_received_slot_descriptors(Default::default());
    let higher_path =
        build_filesystem_received_slot_descriptors(FilesystemReceivedSlotDescriptorsOverrides {
            target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 5_u8,
            }),
            ..Default::default()
        });
    let higher_perm =
        build_filesystem_received_slot_descriptors(FilesystemReceivedSlotDescriptorsOverrides {
            principal_permission_form: Some(
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ),
            ..Default::default()
        });
    let higher_write =
        build_filesystem_received_slot_descriptors(FilesystemReceivedSlotDescriptorsOverrides {
            atomic_write_form: Some(Some(build_atomic_write_form_descriptor(
                AtomicWriteFormDescriptorOverrides {
                    target_permission: Some(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let higher_single_use =
        build_filesystem_received_slot_descriptors(FilesystemReceivedSlotDescriptorsOverrides {
            single_use_input_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 16,
            })),
            ..Default::default()
        });
    let higher_merkle =
        build_filesystem_received_slot_descriptors(FilesystemReceivedSlotDescriptorsOverrides {
            merkle_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..Default::default()
        });

    // Act
    let mut slot_set = BTreeSet::new();
    slot_set.insert(higher_path);
    slot_set.insert(higher_merkle);
    slot_set.insert(base_slots);
    let ordered_slots: Vec<_> = slot_set.into_iter().collect();

    // Assert
    assert_eq!(RESERVED_STAGING_DIRECTORY_SEGMENT, "tmp");
    assert_identifier_all_strictly_ordered(
        "FilesystemPortDomain",
        &FilesystemPortDomain::ALL,
        FilesystemPortDomain::name,
        FilesystemPortDomain::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "ContentAddressedArtifactKind",
        &ContentAddressedArtifactKind::ALL,
        ContentAddressedArtifactKind::name,
        ContentAddressedArtifactKind::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "StagingArtifactRole",
        &StagingArtifactRole::ALL,
        StagingArtifactRole::name,
        StagingArtifactRole::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemMissingEntryPolicy",
        &FilesystemMissingEntryPolicy::ALL,
        FilesystemMissingEntryPolicy::name,
        FilesystemMissingEntryPolicy::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "CompensableRollbackMode",
        &CompensableRollbackMode::ALL,
        CompensableRollbackMode::name,
        CompensableRollbackMode::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemEntryKind",
        &FilesystemEntryKind::ALL,
        FilesystemEntryKind::name,
        FilesystemEntryKind::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemAtomicWriteSettlement",
        &FilesystemAtomicWriteSettlement::ALL,
        FilesystemAtomicWriteSettlement::name,
        FilesystemAtomicWriteSettlement::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "ProvisionalBackupOutcome",
        &ProvisionalBackupOutcome::ALL,
        ProvisionalBackupOutcome::name,
        ProvisionalBackupOutcome::wire_code,
    );
    assert!(base_slots < higher_merkle);
    assert!(base_slots < higher_single_use);
    assert!(base_slots < higher_write);
    assert!(base_slots < higher_perm);
    assert!(base_slots < higher_path);
    assert!(higher_merkle < higher_single_use);
    assert!(higher_single_use < higher_write);
    assert!(higher_write < higher_perm);
    assert!(higher_perm < higher_path);
    assert_eq!(ordered_slots, vec![base_slots, higher_merkle, higher_path]);
} // closed_port_identifiers_and_received_slot_descriptors_order_canonically

/// Covers: SI-05@v2, PR-04@v2, BRANCH-PORT-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-PORT-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-PORT-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed variant of the eight port identifier enums maps to its declared snake-case name and nonzero wire code and round-trips through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: explicit variant-to-(spelling, wire_code) tables across all eight port identifier enums.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> for every row.
/// Assert: every variant matches its exact spelling and wire_code and round-trips to Ok(variant).
#[test]
fn closed_port_identifiers_round_trip_canonical_names_and_wire_codes() {
    // Arrange
    let domain_rows = [
        (FilesystemPortDomain::Domain, "domain", 1_u8),
        (
            FilesystemPortDomain::ContentAddressedArtifactKind,
            "content_addressed_artifact_kind",
            2_u8,
        ),
        (
            FilesystemPortDomain::StagingArtifactRole,
            "staging_artifact_role",
            3_u8,
        ),
        (
            FilesystemPortDomain::MissingEntryPolicy,
            "missing_entry_policy",
            4_u8,
        ),
        (
            FilesystemPortDomain::CompensableRollbackMode,
            "compensable_rollback_mode",
            5_u8,
        ),
        (FilesystemPortDomain::EntryKind, "entry_kind", 6_u8),
        (
            FilesystemPortDomain::AtomicWriteSettlement,
            "atomic_write_settlement",
            7_u8,
        ),
        (
            FilesystemPortDomain::ProvisionalBackupOutcome,
            "provisional_backup_outcome",
            8_u8,
        ),
    ];
    let artifact_rows = [
        (
            ContentAddressedArtifactKind::PrimaryArtifact,
            "primary_artifact",
            1_u8,
        ),
        (
            ContentAddressedArtifactKind::MerkleOutboard,
            "merkle_outboard",
            2_u8,
        ),
    ];
    let staging_rows = [
        (StagingArtifactRole::StagingTemp, "staging_temp", 1_u8),
        (
            StagingArtifactRole::ProvisionalBackup,
            "provisional_backup",
            2_u8,
        ),
    ];
    let missing_rows = [
        (
            FilesystemMissingEntryPolicy::ReportAbsent,
            "report_absent",
            1_u8,
        ),
        (
            FilesystemMissingEntryPolicy::RefuseWhenMissing,
            "refuse_when_missing",
            2_u8,
        ),
    ];
    let rollback_rows = [
        (
            CompensableRollbackMode::RestoreProvisionalBackup,
            "restore_provisional_backup",
            1_u8,
        ),
        (
            CompensableRollbackMode::RemoveNewlyCreatedTarget,
            "remove_newly_created_target",
            2_u8,
        ),
    ];
    let entry_rows = [
        (FilesystemEntryKind::Directory, "directory", 1_u8),
        (FilesystemEntryKind::RegularFile, "regular_file", 2_u8),
    ];
    let settlement_rows = [
        (
            FilesystemAtomicWriteSettlement::StagedAndRenamed,
            "staged_and_renamed",
            1_u8,
        ),
        (
            FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched,
            "idempotent_existing_target_matched",
            2_u8,
        ),
        (
            FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume,
            "promoted_staged_temp_on_resume",
            3_u8,
        ),
    ];
    let backup_rows = [
        (
            ProvisionalBackupOutcome::NotApplicable,
            "not_applicable",
            1_u8,
        ),
        (
            ProvisionalBackupOutcome::BackedUpPriorTarget,
            "backed_up_prior_target",
            2_u8,
        ),
        (
            ProvisionalBackupOutcome::NoPriorTargetExisted,
            "no_prior_target_existed",
            3_u8,
        ),
    ];

    // Act
    let first_domain_from_str = FilesystemPortDomain::try_from("domain");
    let first_domain_from_u8 = FilesystemPortDomain::try_from(1_u8);

    // Assert
    assert_eq!(first_domain_from_str, Ok(FilesystemPortDomain::Domain));
    assert_eq!(first_domain_from_u8, Ok(FilesystemPortDomain::Domain));
    assert_identifier_round_trips(
        &domain_rows,
        FilesystemPortDomain::name,
        FilesystemPortDomain::wire_code,
        FilesystemPortDomain::try_from_name,
        FilesystemPortDomain::try_from_wire_code,
    );
    assert_identifier_round_trips(
        &artifact_rows,
        ContentAddressedArtifactKind::name,
        ContentAddressedArtifactKind::wire_code,
        ContentAddressedArtifactKind::try_from_name,
        ContentAddressedArtifactKind::try_from_wire_code,
    );
    assert_identifier_round_trips(
        &staging_rows,
        StagingArtifactRole::name,
        StagingArtifactRole::wire_code,
        StagingArtifactRole::try_from_name,
        StagingArtifactRole::try_from_wire_code,
    );
    assert_identifier_round_trips(
        &missing_rows,
        FilesystemMissingEntryPolicy::name,
        FilesystemMissingEntryPolicy::wire_code,
        FilesystemMissingEntryPolicy::try_from_name,
        FilesystemMissingEntryPolicy::try_from_wire_code,
    );
    assert_identifier_round_trips(
        &rollback_rows,
        CompensableRollbackMode::name,
        CompensableRollbackMode::wire_code,
        CompensableRollbackMode::try_from_name,
        CompensableRollbackMode::try_from_wire_code,
    );
    assert_identifier_round_trips(
        &entry_rows,
        FilesystemEntryKind::name,
        FilesystemEntryKind::wire_code,
        FilesystemEntryKind::try_from_name,
        FilesystemEntryKind::try_from_wire_code,
    );
    assert_identifier_round_trips(
        &settlement_rows,
        FilesystemAtomicWriteSettlement::name,
        FilesystemAtomicWriteSettlement::wire_code,
        FilesystemAtomicWriteSettlement::try_from_name,
        FilesystemAtomicWriteSettlement::try_from_wire_code,
    );
    assert_identifier_round_trips(
        &backup_rows,
        ProvisionalBackupOutcome::name,
        ProvisionalBackupOutcome::wire_code,
        ProvisionalBackupOutcome::try_from_name,
        ProvisionalBackupOutcome::try_from_wire_code,
    );
} // closed_port_identifiers_round_trip_canonical_names_and_wire_codes

/// Covers: SI-05@v2, PR-04@v2, BRANCH-PORT-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-PORT-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unrecognized boundary names and zero or out-of-range wire codes across all eight port identifier enums fail closed with UnknownIdentifierName or UnknownWireCode carrying the exact FilesystemPortDomain.
/// Arrange: unrecognized string "Bogus" and invalid wire codes (0_u8 and max+1) for each of the eight port identifier enums.
/// Act: evaluate try_from_name and try_from_wire_code across all eight identifier sets.
/// Assert: every call returns Err(UnknownIdentifierName) or Err(UnknownWireCode) naming the exact target FilesystemPortDomain.
#[test]
fn closed_port_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad = "Bogus";

    // Act
    let name_errors = [
        (
            FilesystemPortDomain::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::Domain,
        ),
        (
            ContentAddressedArtifactKind::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::ContentAddressedArtifactKind,
        ),
        (
            StagingArtifactRole::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::StagingArtifactRole,
        ),
        (
            FilesystemMissingEntryPolicy::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::MissingEntryPolicy,
        ),
        (
            CompensableRollbackMode::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::CompensableRollbackMode,
        ),
        (
            FilesystemEntryKind::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::EntryKind,
        ),
        (
            FilesystemAtomicWriteSettlement::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::AtomicWriteSettlement,
        ),
        (
            ProvisionalBackupOutcome::try_from_name(bad).unwrap_err(),
            FilesystemPortDomain::ProvisionalBackupOutcome,
        ),
    ];
    let code_errors = [
        (
            FilesystemPortDomain::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::Domain,
            0_u8,
        ),
        (
            FilesystemPortDomain::try_from_wire_code(9_u8).unwrap_err(),
            FilesystemPortDomain::Domain,
            9_u8,
        ),
        (
            ContentAddressedArtifactKind::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::ContentAddressedArtifactKind,
            0_u8,
        ),
        (
            ContentAddressedArtifactKind::try_from_wire_code(3_u8).unwrap_err(),
            FilesystemPortDomain::ContentAddressedArtifactKind,
            3_u8,
        ),
        (
            StagingArtifactRole::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::StagingArtifactRole,
            0_u8,
        ),
        (
            StagingArtifactRole::try_from_wire_code(3_u8).unwrap_err(),
            FilesystemPortDomain::StagingArtifactRole,
            3_u8,
        ),
        (
            FilesystemMissingEntryPolicy::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::MissingEntryPolicy,
            0_u8,
        ),
        (
            FilesystemMissingEntryPolicy::try_from_wire_code(3_u8).unwrap_err(),
            FilesystemPortDomain::MissingEntryPolicy,
            3_u8,
        ),
        (
            CompensableRollbackMode::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::CompensableRollbackMode,
            0_u8,
        ),
        (
            CompensableRollbackMode::try_from_wire_code(3_u8).unwrap_err(),
            FilesystemPortDomain::CompensableRollbackMode,
            3_u8,
        ),
        (
            FilesystemEntryKind::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::EntryKind,
            0_u8,
        ),
        (
            FilesystemEntryKind::try_from_wire_code(3_u8).unwrap_err(),
            FilesystemPortDomain::EntryKind,
            3_u8,
        ),
        (
            FilesystemAtomicWriteSettlement::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::AtomicWriteSettlement,
            0_u8,
        ),
        (
            FilesystemAtomicWriteSettlement::try_from_wire_code(4_u8).unwrap_err(),
            FilesystemPortDomain::AtomicWriteSettlement,
            4_u8,
        ),
        (
            ProvisionalBackupOutcome::try_from_wire_code(0_u8).unwrap_err(),
            FilesystemPortDomain::ProvisionalBackupOutcome,
            0_u8,
        ),
        (
            ProvisionalBackupOutcome::try_from_wire_code(4_u8).unwrap_err(),
            FilesystemPortDomain::ProvisionalBackupOutcome,
            4_u8,
        ),
    ];

    // Assert
    for (err, expected_domain) in name_errors {
        assert_eq!(
            err,
            FilesystemPortError::UnknownIdentifierName {
                domain: expected_domain,
                unrecognized_name: bad.to_owned(),
            }
        );
    }
    for (err, expected_domain, expected_code) in code_errors {
        assert_eq!(
            err,
            FilesystemPortError::UnknownWireCode {
                domain: expected_domain,
                wire_code: expected_code,
            }
        );
    }
} // closed_port_identifiers_refuse_unknown_names_and_wire_codes
