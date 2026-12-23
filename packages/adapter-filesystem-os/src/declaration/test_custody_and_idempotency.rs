//! Unit tests proving `CustodyKeyringStore` and `JobAndIdempotencyStore` full-ceiling and low-ceiling declaration branches for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemHolderScope, FilesystemIdentifier, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};

use crate::settings::{
    DEFAULT_FILESYSTEM_MAX_IO_BYTES, OsFilesystemSettingsOverrides, build_os_filesystem_settings,
};

use super::declare_os_filesystem;
use super::interface::{
    OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
    OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH, OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT,
};
use super::mock::{
    DeclareOsFilesystemDepsOverrides, DeclareOsFilesystemParamsOverrides,
    DeclareOsFilesystemPayloadOverrides, build_declare_os_filesystem_deps,
    build_declare_os_filesystem_params, build_declare_os_filesystem_payload,
};
use super::test::{
    expected_finality_declarations, expected_identity_partitioned_path_forms,
    expected_public_multi_use_writes, expected_strict_permissions,
};

fn build_secret_multi_use_writes(
    holder_scope: FilesystemHolderScope,
    secret_forms: &[SecretFormDescriptor],
    max_payload_bytes: u64,
) -> BTreeSet<AtomicWriteFormDescriptor> {
    let mut forms = BTreeSet::new();
    for &secret_form in secret_forms {
        for replacement_policy in AtomicTargetReplacementPolicy::ALL {
            let descriptor = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                holder_scope,
                target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                replacement_policy,
                payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret {
                    secret_form,
                },
                optional_single_use_input: None,
                required_merkle_root_form: None,
                settled_output_custody: OutputSlotCustodyMode::EncryptedMultiUse,
                max_payload_bytes,
            });
            assert!(descriptor.is_ok(), "expected valid secret multi-use form");
            if let Ok(valid) = descriptor {
                forms.insert(valid);
            }
        }
    }
    forms
}

fn build_secret_single_use_writes(
    holder_scope: FilesystemHolderScope,
    single_use_forms: &[(SingleUseFormDescriptor, SecretFormDescriptor)],
    max_payload_bytes: u64,
) -> BTreeSet<AtomicWriteFormDescriptor> {
    let mut forms = BTreeSet::new();
    for &(single_use_form, secret_form) in single_use_forms {
        for replacement_policy in AtomicTargetReplacementPolicy::ALL {
            let descriptor = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                holder_scope,
                target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                replacement_policy,
                payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret {
                    secret_form,
                },
                optional_single_use_input: Some(single_use_form),
                required_merkle_root_form: None,
                settled_output_custody: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                max_payload_bytes,
            });
            assert!(descriptor.is_ok(), "expected valid secret single-use form");
            if let Ok(valid) = descriptor {
                forms.insert(valid);
            }
        }
    }
    forms
}

fn build_public_single_use_writes(
    holder_scope: FilesystemHolderScope,
    single_use_form: SingleUseFormDescriptor,
    max_payload_bytes: u64,
) -> BTreeSet<AtomicWriteFormDescriptor> {
    let mut forms = BTreeSet::new();
    for replacement_policy in AtomicTargetReplacementPolicy::ALL {
        let descriptor = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
            holder_scope,
            target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            replacement_policy,
            payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
            optional_single_use_input: Some(single_use_form),
            required_merkle_root_form: None,
            settled_output_custody: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            max_payload_bytes,
        });
        assert!(descriptor.is_ok(), "expected valid public single-use form");
        if let Ok(valid) = descriptor {
            forms.insert(valid);
        }
    }
    forms
}

const CUSTODY_KEY_SECRET_WRAPPING: SecretFormDescriptor = SecretFormDescriptor::WrappingKey {
    declared_byte_length: OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
};
const CUSTODY_KEY_SECRET_HOLDER_SEED: SecretFormDescriptor = SecretFormDescriptor::HolderSeed {
    declared_byte_length: OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
};
const CUSTODY_KEY_SECRET_PUBLISHER_SEED: SecretFormDescriptor =
    SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
    };
const CUSTODY_PROTOCOL_IDENTITY_KEY: SecretFormDescriptor =
    SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
    };
const CUSTODY_PROTOCOL_PQ_ANCHOR: SecretFormDescriptor =
    SecretFormDescriptor::PostQuantumAnchorKey {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
    };
const CUSTODY_PROTOCOL_RECIPIENT_SECRET: SecretFormDescriptor =
    SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
    };
const CUSTODY_PROTOCOL_ISSUANCE_SECRET: SecretFormDescriptor =
    SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
    };

const WRAPPING_SINGLE_USE_PAIR: (SingleUseFormDescriptor, SecretFormDescriptor) = (
    SingleUseFormDescriptor::Unscoped {
        secret_form: CUSTODY_KEY_SECRET_WRAPPING,
    },
    CUSTODY_KEY_SECRET_WRAPPING,
);
const ASSET_SINGLE_USE_PAIR: (SingleUseFormDescriptor, SecretFormDescriptor) = (
    SingleUseFormDescriptor::AssetScoped {
        secret_form: CUSTODY_PROTOCOL_ISSUANCE_SECRET,
    },
    CUSTODY_PROTOCOL_ISSUANCE_SECRET,
);
const ENTITLEMENT_SINGLE_USE_PAIR: (SingleUseFormDescriptor, SecretFormDescriptor) = (
    SingleUseFormDescriptor::EntitlementScoped {
        secret_form: CUSTODY_PROTOCOL_ISSUANCE_SECRET,
    },
    CUSTODY_PROTOCOL_ISSUANCE_SECRET,
);
const THREE_SECRET_SINGLE_USE_PAIRS: [(SingleUseFormDescriptor, SecretFormDescriptor); 3] = [
    WRAPPING_SINGLE_USE_PAIR,
    ASSET_SINGLE_USE_PAIR,
    ENTITLEMENT_SINGLE_USE_PAIR,
];

/// Covers: SI-05, PR-04, BRANCH-DECLARE-CUSTODY-KEYRING-SCOPE-FULL-CEILING
/// Contract: declare_os_filesystem for CustodyKeyringStore with max_io_bytes >= 64 admits 11 path forms, 3 strict permissions, 24 atomic-write forms (4 public + 14 custody-protected multi-use over all 7 CustodyProtected kinds + 6 secret-backed single-use), 3 single-use forms, zero MemoryOnly forms, and 6 finality declarations.
/// Arrange: CustodyKeyringStore settings at the exact 64-byte threshold and DEFAULT_FILESYSTEM_MAX_IO_BYTES.
/// Act: invoke declare_os_filesystem for each ceiling.
/// Assert: returns Ok with identifier Os, holder_scope CustodyKeyringStore, exact 11 path forms, 3 strict permissions, 24 write forms, 3 single-use forms, every secret form is CustodyProtected (zero MemoryOnly), and 6 finality declarations.
#[test]
fn declare_custody_keyring_scope_full_ceiling_admits_twenty_four_writes_and_three_single_use_forms()
{
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let all_seven_custody = [
        CUSTODY_KEY_SECRET_WRAPPING,
        CUSTODY_KEY_SECRET_HOLDER_SEED,
        CUSTODY_KEY_SECRET_PUBLISHER_SEED,
        CUSTODY_PROTOCOL_IDENTITY_KEY,
        CUSTODY_PROTOCOL_PQ_ANCHOR,
        CUSTODY_PROTOCOL_RECIPIENT_SECRET,
        CUSTODY_PROTOCOL_ISSUANCE_SECRET,
    ];
    let expected_single_use: BTreeSet<SingleUseFormDescriptor> = THREE_SECRET_SINGLE_USE_PAIRS
        .iter()
        .map(|&(su, _)| su)
        .collect();
    let expected_paths =
        expected_identity_partitioned_path_forms(FilesystemHolderScope::CustodyKeyringStore);

    for max_io_bytes in [64_u64, DEFAULT_FILESYSTEM_MAX_IO_BYTES] {
        let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            max_io_bytes: Some(max_io_bytes),
            ..OsFilesystemSettingsOverrides::default()
        });
        let mut expected_writes = expected_public_multi_use_writes(
            FilesystemHolderScope::CustodyKeyringStore,
            &[
                PrincipalPermissionFormDescriptor::FileReadWrite,
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ],
            None,
            max_io_bytes,
        );
        expected_writes.extend(build_secret_multi_use_writes(
            FilesystemHolderScope::CustodyKeyringStore,
            &all_seven_custody,
            max_io_bytes,
        ));
        expected_writes.extend(build_secret_single_use_writes(
            FilesystemHolderScope::CustodyKeyringStore,
            &THREE_SECRET_SINGLE_USE_PAIRS,
            max_io_bytes,
        ));

        // Act
        let result = declare_os_filesystem(
            &deps,
            params,
            build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
                settings: Some(settings),
            }),
        );

        // Assert
        assert!(
            result.is_ok(),
            "CustodyKeyringStore full ceiling must succeed"
        );
        if let Ok(declaration) = result {
            assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
            assert_eq!(
                declaration.holder_scope(),
                FilesystemHolderScope::CustodyKeyringStore
            );
            assert_eq!(declaration.admitted_path_forms().len(), 11);
            assert_eq!(declaration.admitted_path_forms(), &expected_paths);
            assert_eq!(
                declaration.admitted_permission_forms(),
                &expected_strict_permissions()
            );
            assert_eq!(declaration.admitted_atomic_write_forms().len(), 24);
            assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
            assert_eq!(declaration.admitted_single_use_forms().len(), 3);
            assert_eq!(
                declaration.admitted_single_use_forms(),
                &expected_single_use
            );
            for write_form in declaration.admitted_atomic_write_forms() {
                if let PayloadPersistenceClass::CustodyProtectedSecret { secret_form } =
                    write_form.payload_persistence()
                {
                    assert_eq!(
                        secret_form.custody_class(),
                        SecretCustodyClass::CustodyProtected
                    );
                }
            }
            assert_eq!(
                declaration.admitted_finality_declarations(),
                &expected_finality_declarations()
            );
        }
    }
} // declare_custody_keyring_scope_full_ceiling_admits_twenty_four_writes_and_three_single_use_forms

/// Covers: SI-05, PR-04, BRANCH-DECLARE-CUSTODY-KEYRING-SCOPE-LOW-CEILING
/// Contract: declare_os_filesystem for CustodyKeyringStore with max_io_bytes < 64 gates custody and single-use forms by declared_byte_length <= max_io_bytes, yielding 4 writes / 0 single-use for 1..=31 bytes and 12 writes / 1 single-use (Unscoped WrappingKey 32) for 32..=63 bytes.
/// Arrange: CustodyKeyringStore settings at boundary ceilings 1, 31, 32, and 63 bytes.
/// Act: invoke declare_os_filesystem for each low ceiling.
/// Assert: 1 and 31 bytes yield exact 4 writes and 0 single-use; 32 and 63 bytes yield exact 12 writes and 1 single-use (Unscoped WrappingKey 32); path, permission, and finality sets remain invariant.
#[test]
fn declare_custody_keyring_scope_low_ceiling_gates_custody_and_single_use_forms_by_max_io_bytes() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let expected_paths =
        expected_identity_partitioned_path_forms(FilesystemHolderScope::CustodyKeyringStore);
    let wrapping_single_use = SingleUseFormDescriptor::Unscoped {
        secret_form: CUSTODY_KEY_SECRET_WRAPPING,
    };

    for (max_io_bytes, expects_32_byte_forms) in
        [(1_u64, false), (31, false), (32, true), (63, true)]
    {
        let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            max_io_bytes: Some(max_io_bytes),
            ..OsFilesystemSettingsOverrides::default()
        });
        let mut expected_writes = expected_public_multi_use_writes(
            FilesystemHolderScope::CustodyKeyringStore,
            &[
                PrincipalPermissionFormDescriptor::FileReadWrite,
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ],
            None,
            max_io_bytes,
        );
        let mut expected_single_use = BTreeSet::new();
        if expects_32_byte_forms {
            expected_writes.extend(build_secret_multi_use_writes(
                FilesystemHolderScope::CustodyKeyringStore,
                &[
                    CUSTODY_KEY_SECRET_WRAPPING,
                    CUSTODY_KEY_SECRET_HOLDER_SEED,
                    CUSTODY_KEY_SECRET_PUBLISHER_SEED,
                ],
                max_io_bytes,
            ));
            expected_writes.extend(build_secret_single_use_writes(
                FilesystemHolderScope::CustodyKeyringStore,
                &[(wrapping_single_use, CUSTODY_KEY_SECRET_WRAPPING)],
                max_io_bytes,
            ));
            expected_single_use.insert(wrapping_single_use);
        }

        // Act
        let result = declare_os_filesystem(
            &deps,
            params,
            build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
                settings: Some(settings),
            }),
        );

        // Assert
        assert!(
            result.is_ok(),
            "CustodyKeyringStore low ceiling must succeed"
        );
        if let Ok(declaration) = result {
            assert_eq!(declaration.admitted_path_forms(), &expected_paths);
            assert_eq!(
                declaration.admitted_permission_forms(),
                &expected_strict_permissions()
            );
            assert_eq!(
                declaration.admitted_atomic_write_forms().len(),
                if expects_32_byte_forms { 12 } else { 4 }
            );
            assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
            assert_eq!(
                declaration.admitted_single_use_forms(),
                &expected_single_use
            );
            assert_eq!(
                declaration.admitted_finality_declarations(),
                &expected_finality_declarations()
            );
        }
    }
} // declare_custody_keyring_scope_low_ceiling_gates_custody_and_single_use_forms_by_max_io_bytes

/// Covers: SI-05, PR-04, BRANCH-DECLARE-JOB-AND-IDEMPOTENCY-SCOPE-FULL-CEILING
/// Contract: declare_os_filesystem for JobAndIdempotencyStore with max_io_bytes >= 65 admits 11 path forms, 3 strict permissions, 20 atomic-write forms (4 public multi-use + 2 DeploymentId public single-use + 8 custody multi-use + 6 secret single-use), 4 single-use forms, zero inner family selections, and 6 finality declarations.
/// Arrange: JobAndIdempotencyStore settings at the exact 65-byte VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES threshold and DEFAULT_FILESYSTEM_MAX_IO_BYTES.
/// Act: invoke declare_os_filesystem for each ceiling.
/// Assert: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES equals 65; returns Ok with identifier Os, OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT == 0, holder_scope JobAndIdempotencyStore, exact 11 path forms, 3 strict permissions, 20 atomic-write forms, 4 single-use forms (DeploymentId + 3 secret forms), and 6 finality declarations.
#[test]
fn declare_job_and_idempotency_scope_full_ceiling_admits_twenty_writes_and_four_single_use_forms() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let deployment_single_use =
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let job_secret_forms = [
        CUSTODY_KEY_SECRET_WRAPPING,
        CUSTODY_KEY_SECRET_HOLDER_SEED,
        CUSTODY_PROTOCOL_IDENTITY_KEY,
        CUSTODY_PROTOCOL_ISSUANCE_SECRET,
    ];
    let mut expected_single_use = BTreeSet::from([deployment_single_use]);
    for &(su, _) in &THREE_SECRET_SINGLE_USE_PAIRS {
        expected_single_use.insert(su);
    }
    let expected_paths =
        expected_identity_partitioned_path_forms(FilesystemHolderScope::JobAndIdempotencyStore);
    let threshold_u64 = u64::try_from(VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES);
    assert_eq!(threshold_u64, Ok(65_u64));

    for max_io_bytes in [65_u64, DEFAULT_FILESYSTEM_MAX_IO_BYTES] {
        let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
            max_io_bytes: Some(max_io_bytes),
            ..OsFilesystemSettingsOverrides::default()
        });
        let mut expected_writes = expected_public_multi_use_writes(
            FilesystemHolderScope::JobAndIdempotencyStore,
            &[
                PrincipalPermissionFormDescriptor::FileReadWrite,
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ],
            None,
            max_io_bytes,
        );
        expected_writes.extend(build_public_single_use_writes(
            FilesystemHolderScope::JobAndIdempotencyStore,
            deployment_single_use,
            max_io_bytes,
        ));
        expected_writes.extend(build_secret_multi_use_writes(
            FilesystemHolderScope::JobAndIdempotencyStore,
            &job_secret_forms,
            max_io_bytes,
        ));
        expected_writes.extend(build_secret_single_use_writes(
            FilesystemHolderScope::JobAndIdempotencyStore,
            &THREE_SECRET_SINGLE_USE_PAIRS,
            max_io_bytes,
        ));

        // Act
        let result = declare_os_filesystem(
            &deps,
            params,
            build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
                settings: Some(settings),
            }),
        );

        // Assert
        assert!(
            result.is_ok(),
            "JobAndIdempotencyStore full ceiling must succeed"
        );
        if let Ok(declaration) = result {
            assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
            assert_eq!(OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT, 0);
            assert_eq!(
                declaration.holder_scope(),
                FilesystemHolderScope::JobAndIdempotencyStore
            );
            assert_eq!(declaration.admitted_path_forms().len(), 11);
            assert_eq!(declaration.admitted_path_forms(), &expected_paths);
            assert_eq!(
                declaration.admitted_permission_forms(),
                &expected_strict_permissions()
            );
            assert_eq!(declaration.admitted_atomic_write_forms().len(), 20);
            assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
            assert_eq!(declaration.admitted_single_use_forms().len(), 4);
            assert_eq!(
                declaration.admitted_single_use_forms(),
                &expected_single_use
            );
            assert_eq!(
                declaration.admitted_finality_declarations(),
                &expected_finality_declarations()
            );
        }
    }
} // declare_job_and_idempotency_scope_full_ceiling_admits_twenty_writes_and_four_single_use_forms

/// Covers: SI-05, PR-04, BRANCH-DECLARE-JOB-AND-IDEMPOTENCY-SCOPE-LOW-CEILING
/// Contract: declare_os_filesystem for JobAndIdempotencyStore with max_io_bytes < 65 gates custody multi-use, secret single-use, and DeploymentId public single-use forms by declared_byte_length <= max_io_bytes, yielding 4/0 for 1..=31, 10/1 for 32..=63, and 18/3 at 64 bytes.
/// Arrange: JobAndIdempotencyStore settings at boundary ceilings 1, 31, 32, 63, and 64 bytes.
/// Act: invoke declare_os_filesystem for each low ceiling.
/// Assert: exact write-form and single-use sets match (4, 0) at 1 and 31, (10, 1) at 32 and 63, and (18, 3) at 64 bytes (excluding 65-byte DeploymentId), with invariant path, permission, and finality sets.
#[test]
fn declare_job_and_idempotency_scope_low_ceiling_gates_forms_at_31_32_63_and_64_bytes() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let expected_paths =
        expected_identity_partitioned_path_forms(FilesystemHolderScope::JobAndIdempotencyStore);
    let deployment_single_use =
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();

    let cases = [
        (1_u64, 4_usize, 0_usize),
        (31_u64, 4_usize, 0_usize),
        (32_u64, 10_usize, 1_usize),
        (63_u64, 10_usize, 1_usize),
        (64_u64, 18_usize, 3_usize),
    ];

    for (max_io_bytes, expected_write_count, expected_single_use_count) in cases {
        let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
            max_io_bytes: Some(max_io_bytes),
            ..OsFilesystemSettingsOverrides::default()
        });
        let mut expected_writes = expected_public_multi_use_writes(
            FilesystemHolderScope::JobAndIdempotencyStore,
            &[
                PrincipalPermissionFormDescriptor::FileReadWrite,
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ],
            None,
            max_io_bytes,
        );
        let mut expected_single_use = BTreeSet::new();
        if max_io_bytes >= 32 {
            expected_writes.extend(build_secret_multi_use_writes(
                FilesystemHolderScope::JobAndIdempotencyStore,
                &[CUSTODY_KEY_SECRET_WRAPPING, CUSTODY_KEY_SECRET_HOLDER_SEED],
                max_io_bytes,
            ));
            expected_writes.extend(build_secret_single_use_writes(
                FilesystemHolderScope::JobAndIdempotencyStore,
                &[WRAPPING_SINGLE_USE_PAIR],
                max_io_bytes,
            ));
            expected_single_use.insert(WRAPPING_SINGLE_USE_PAIR.0);
        }
        if max_io_bytes >= 64 {
            expected_writes.extend(build_secret_multi_use_writes(
                FilesystemHolderScope::JobAndIdempotencyStore,
                &[
                    CUSTODY_PROTOCOL_IDENTITY_KEY,
                    CUSTODY_PROTOCOL_ISSUANCE_SECRET,
                ],
                max_io_bytes,
            ));
            expected_writes.extend(build_secret_single_use_writes(
                FilesystemHolderScope::JobAndIdempotencyStore,
                &[ASSET_SINGLE_USE_PAIR, ENTITLEMENT_SINGLE_USE_PAIR],
                max_io_bytes,
            ));
            expected_single_use.insert(ASSET_SINGLE_USE_PAIR.0);
            expected_single_use.insert(ENTITLEMENT_SINGLE_USE_PAIR.0);
        }

        // Act
        let result = declare_os_filesystem(
            &deps,
            params,
            build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
                settings: Some(settings),
            }),
        );

        // Assert
        assert!(
            result.is_ok(),
            "JobAndIdempotencyStore low ceiling must succeed"
        );
        if let Ok(declaration) = result {
            assert_eq!(declaration.admitted_path_forms(), &expected_paths);
            assert_eq!(
                declaration.admitted_permission_forms(),
                &expected_strict_permissions()
            );
            assert_eq!(
                declaration.admitted_atomic_write_forms().len(),
                expected_write_count
            );
            assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
            assert_eq!(
                declaration.admitted_single_use_forms().len(),
                expected_single_use_count
            );
            assert_eq!(
                declaration.admitted_single_use_forms(),
                &expected_single_use
            );
            assert!(
                !declaration
                    .admitted_single_use_forms()
                    .contains(&deployment_single_use)
            );
            assert_eq!(
                declaration.admitted_finality_declarations(),
                &expected_finality_declarations()
            );
        }
    }
} // declare_job_and_idempotency_scope_low_ceiling_gates_forms_at_31_32_63_and_64_bytes
