//! Unit tests proving monotonic holder-scope authority narrowing and custody slot policy classification for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, LeaseDurationBoundsOverrides,
    RetentionBoundsOverrides, SingleUseCustodySlotForm, build_idempotency_namespace,
    build_lease_duration_bounds, build_retention_bounds,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_LEASE_DURATION_MILLIS,
    DEFAULT_MAX_RETENTION_DURATION_MILLIS, DEFAULT_MIN_LEASE_DURATION_MILLIS,
    DEFAULT_MIN_RETENTION_DURATION_MILLIS, DEFAULT_SCAN_BATCH_RECORDS,
    RedbIdempotencyStoreSettingsOverrides, build_redb_idempotency_store_settings,
};

use super::interface::{RedbCustodyStoragePolicy, RedbDeclarationError};
use super::mock::build_redb_idempotency_store_declaration;

/// Covers: XA-03@v2, CR-07@v3, BRANCH-NARROW-FOR-HOLDER-VALID, BRANCH-NARROW-FOR-HOLDER-NAMESPACE-MISMATCH@v2, BRANCH-NARROW-FOR-HOLDER-CAPABILITY-WIDENING-REFUSED@v2, BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED@v2
/// Contract: narrow_for_holder_settings permits monotonic narrowing (and equal preservation) from static or holder-scoped declarations while refusing namespace changes, table/operation widening, lease/retention bound widening, scan-batch widening, and call-deadline widening and emitting secret-free warn events naming member_id="redb" with zero duration fields.
/// Arrange: a holder-scoped parent declaration alongside a stricter child settings instance, widening settings instances covering every refusal arm (including both lower-bound and upper-bound lease/retention widening), and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::declaration".
/// Act: invoke narrow_for_holder_settings with the stricter settings, equal settings, each widening settings instance, and lower-bound widening against the narrowed child declaration under capture.
/// Assert: stricter and equal narrowing return Ok with updated HolderScoped bounds while every widening attempt returns its exact RedbDeclarationError variant and emits a WARN event naming member_id="redb" without duration_millis.
#[test]
fn narrow_for_holder_settings_enforces_monotonic_authority_narrowing() {
    // Arrange
    let parent_settings = build_redb_idempotency_store_settings(Default::default());
    let parent_decl = build_redb_idempotency_store_declaration(Default::default())
        .narrow_for_holder_settings(&parent_settings)
        .expect("parent narrowing from static ceiling succeeds");

    let stricter_settings =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
            ])),
            lease_duration_bounds: Some(build_lease_duration_bounds(
                LeaseDurationBoundsOverrides {
                    min_millis: Some(2_000),
                    max_millis: Some(60_000),
                },
            )),
            retention_bounds: Some(build_retention_bounds(RetentionBoundsOverrides {
                min_millis: Some(60_000),
                max_millis: Some(172_800_000),
            })),
            call_deadline_millis: Some(4_000),
            max_scan_batch_records: Some(16),
            ..Default::default()
        });

    let widening_cases = vec![
        (
            "BRANCH-NARROW-FOR-HOLDER-NAMESPACE-MISMATCH:different_namespace",
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                    namespace: Some("holder.beta.stage".to_owned()),
                })),
                ..Default::default()
            }),
            RedbDeclarationError::NamespaceNarrowingMismatch,
        ),
        (
            "BRANCH-NARROW-FOR-HOLDER-CAPABILITY-WIDENING-REFUSED:table_scope_widening",
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                admitted_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
                ..Default::default()
            }),
            RedbDeclarationError::TableScopeWideningRefused {
                disallowed_table: IdempotencyRecordTableKind::SagaRuns,
            },
        ),
        (
            "BRANCH-NARROW-FOR-HOLDER-CAPABILITY-WIDENING-REFUSED:operation_scope_widening",
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                admitted_operations: Some(BTreeSet::from([
                    IdempotencyStoreOperationKind::AcquireStageLease,
                    IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
                ])),
                ..Default::default()
            }),
            RedbDeclarationError::OperationScopeWideningRefused {
                disallowed_operation: IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            },
        ),
        (
            "BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED:lease_max_widening",
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                lease_duration_bounds: Some(build_lease_duration_bounds(
                    LeaseDurationBoundsOverrides {
                        min_millis: Some(DEFAULT_MIN_LEASE_DURATION_MILLIS),
                        max_millis: Some(DEFAULT_MAX_LEASE_DURATION_MILLIS.saturating_add(1)),
                    },
                )),
                ..Default::default()
            }),
            RedbDeclarationError::LeaseBoundsWideningRefused {
                parent_min_millis: DEFAULT_MIN_LEASE_DURATION_MILLIS,
                parent_max_millis: DEFAULT_MAX_LEASE_DURATION_MILLIS,
                requested_min_millis: DEFAULT_MIN_LEASE_DURATION_MILLIS,
                requested_max_millis: DEFAULT_MAX_LEASE_DURATION_MILLIS.saturating_add(1),
            },
        ),
        (
            "BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED:retention_max_widening",
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                retention_bounds: Some(build_retention_bounds(RetentionBoundsOverrides {
                    min_millis: Some(DEFAULT_MIN_RETENTION_DURATION_MILLIS),
                    max_millis: Some(DEFAULT_MAX_RETENTION_DURATION_MILLIS.saturating_add(1)),
                })),
                ..Default::default()
            }),
            RedbDeclarationError::RetentionBoundsWideningRefused {
                parent_min_millis: DEFAULT_MIN_RETENTION_DURATION_MILLIS,
                parent_max_millis: DEFAULT_MAX_RETENTION_DURATION_MILLIS,
                requested_min_millis: DEFAULT_MIN_RETENTION_DURATION_MILLIS,
                requested_max_millis: DEFAULT_MAX_RETENTION_DURATION_MILLIS.saturating_add(1),
            },
        ),
        (
            "BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED:scan_batch_widening",
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                max_scan_batch_records: Some(DEFAULT_SCAN_BATCH_RECORDS.saturating_add(1)),
                ..Default::default()
            }),
            RedbDeclarationError::ScanBatchWideningRefused {
                parent_max_records: DEFAULT_SCAN_BATCH_RECORDS,
                requested_max_records: DEFAULT_SCAN_BATCH_RECORDS.saturating_add(1),
            },
        ),
        (
            "BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED:call_deadline_widening",
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                call_deadline_millis: Some(DEFAULT_CALL_DEADLINE_MILLIS.saturating_add(1)),
                ..Default::default()
            }),
            RedbDeclarationError::CallDeadlineWideningRefused {
                parent_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
                requested_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS.saturating_add(1),
            },
        ),
    ];

    let lease_min_widening =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
            ])),
            lease_duration_bounds: Some(build_lease_duration_bounds(
                LeaseDurationBoundsOverrides {
                    min_millis: Some(1_000),
                    max_millis: Some(60_000),
                },
            )),
            ..Default::default()
        });

    // Act
    let narrowed = parent_decl.narrow_for_holder_settings(&stricter_settings);
    let preserved = parent_decl.narrow_for_holder_settings(&parent_settings);
    let narrowed_decl = narrowed.expect("monotonic narrowing succeeds");
    let lease_min_widened = narrowed_decl.narrow_for_holder_settings(&lease_min_widening);

    // Assert
    assert_eq!(preserved, Ok(parent_decl.clone()));
    assert_eq!(narrowed_decl.call_deadline_millis(), 4_000);
    assert_eq!(
        narrowed_decl
            .inner_selections()
            .filesystem()
            .call_deadline_ceiling_millis(),
        4_000
    );
    assert_eq!(
        narrowed_decl.member_declaration().max_scan_batch_records(),
        16
    );
    assert_eq!(
        narrowed_decl.member_declaration().supported_operations(),
        &BTreeSet::from([IdempotencyStoreOperationKind::AcquireStageLease])
    );
    assert_eq!(
        lease_min_widened,
        Err(RedbDeclarationError::LeaseBoundsWideningRefused {
            parent_min_millis: 2_000,
            parent_max_millis: 60_000,
            requested_min_millis: 1_000,
            requested_max_millis: 60_000,
        })
    );

    for (case_name, widening, expected_error) in widening_cases {
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_idempotency_store_redb::declaration".to_owned()],
            max_records: 8,
        });

        // Act
        let result = parent_decl.narrow_for_holder_settings(&widening);
        let captured = guard.finish();

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
        assert_eq!(captured.events.len(), 1, "{case_name}");
        let event = &captured.events[0];
        assert_eq!(event.level, tracing::Level::WARN, "{case_name}");
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name()),
            "{case_name}"
        );
        assert!(event.field("duration_millis").is_none(), "{case_name}");
    }
} // narrow_for_holder_settings_enforces_monotonic_authority_narrowing

/// Covers: XA-03@v2, CR-07@v3, BRANCH-CUSTODY-SLOT-MEMORY-ONLY-OR-INVALID-REFUSED, BRANCH-CUSTODY-SLOT-ENCRYPTED-AT-REST, BRANCH-CUSTODY-SLOT-CANONICAL-PUBLIC
/// Contract: admits_custody_slot_form refuses MemoryOnly secret forms and out-of-bounds byte lengths, routes IssuanceSecret and CustodyProtected secret wrappers to AtRestEncryptedViaAes256Gcm, and routes public single-use forms to CanonicalPublicBytes.
/// Arrange: a validated RedbIdempotencyStoreDeclaration alongside memory-only, zero-length, secret-protected, and public SingleUseCustodySlotForm variants.
/// Act: invoke admits_custody_slot_form on each slot form.
/// Assert: MemoryOnly and zero-length forms fail with IdempotencyStore(declaration_error), secret custody forms return AtRestEncryptedViaAes256Gcm, and public forms return CanonicalPublicBytes.
#[test]
fn admits_custody_slot_form_classifies_encrypted_public_and_refused_slots() {
    // Arrange
    let decl = build_redb_idempotency_store_declaration(Default::default());
    let mem_only_cred = SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 64,
        },
    });
    let zero_len_public =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 0,
        });
    let encrypted_secret =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        });
    let encrypted_issuance =
        SingleUseCustodySlotForm::IssuanceSecret(IssuanceSecretFormDescriptor::C12MpCat5Asset);
    let public_raw =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 64,
        });
    let public_deploy = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let public_intent =
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712);
    let public_voucher =
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned);

    // Act
    let mem_only_res = decl.admits_custody_slot_form(mem_only_cred);
    let zero_len_res = decl.admits_custody_slot_form(zero_len_public);
    let encrypted_secret_res = decl.admits_custody_slot_form(encrypted_secret);
    let encrypted_issuance_res = decl.admits_custody_slot_form(encrypted_issuance);
    let public_raw_res = decl.admits_custody_slot_form(public_raw);
    let public_deploy_res = decl.admits_custody_slot_form(public_deploy);
    let public_intent_res = decl.admits_custody_slot_form(public_intent);
    let public_voucher_res = decl.admits_custody_slot_form(public_voucher);

    // Assert
    assert_eq!(
        mem_only_res,
        Err(RedbDeclarationError::IdempotencyStore(
            IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }
        ))
    );
    assert_eq!(
        zero_len_res,
        Err(RedbDeclarationError::IdempotencyStore(
            IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        encrypted_secret_res,
        Ok(RedbCustodyStoragePolicy::AtRestEncryptedViaAes256Gcm)
    );
    assert_eq!(
        encrypted_issuance_res,
        Ok(RedbCustodyStoragePolicy::AtRestEncryptedViaAes256Gcm)
    );
    assert_eq!(
        public_raw_res,
        Ok(RedbCustodyStoragePolicy::CanonicalPublicBytes)
    );
    assert_eq!(
        public_deploy_res,
        Ok(RedbCustodyStoragePolicy::CanonicalPublicBytes)
    );
    assert_eq!(
        public_intent_res,
        Ok(RedbCustodyStoragePolicy::CanonicalPublicBytes)
    );
    assert_eq!(
        public_voucher_res,
        Ok(RedbCustodyStoragePolicy::CanonicalPublicBytes)
    );
} // admits_custody_slot_form_classifies_encrypted_public_and_refused_slots
