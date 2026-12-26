//! Unit tests for [`super::SeedHostReconcileError`] opaque member-source downcasting, consuming single-use recovery, outer equality, secret-free formatting, and `Error::source`.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, SingleUseCustodyValue, build_single_use_custody_slot,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyMemberErrorParamsOverrides,
    PreCustodyRefusalErrorParamsOverrides, RecoveredRawWrapperSlotOverrides,
    RecoveredSingleUseInputsOverrides, build_pre_custody_member_error_params,
    build_pre_custody_refusal_error_params, build_recovered_raw_wrapper_slot,
    build_recovered_single_use_inputs,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostDeclarationError, SeedHostIdentifier, SeedHostOperationKind,
    SeedHostSingleUseTicketOverrides, SeedHostSingleUseTicketPayload,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides, SeedHostBoundaryError,
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorParamsOverrides,
    SeedHostInfallibleCause, SeedHostPreEffectDisposition, build_sample_seed_host_member_error,
    build_seed_host_error_params,
};
use crate::port::build_seed_host_lease_context;

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileOutputViolation, SeedHostReconcileOutputViolationKind,
    SeedHostReconcileValidationError, SeedHostStoreRecordIntegrityError,
    SeedHostStoreRecordIntegrityKind,
};
use super::mock::{
    SeedHostReconcileOutputViolationOverrides, SeedHostStoreRecordIntegrityErrorOverrides,
    build_seed_host_reconcile_output_violation, build_seed_host_store_record_integrity_error,
};
use super::test_harness::TestResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SampleStoreSourceError(&'static str);

impl Display for SampleStoreSourceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for SampleStoreSourceError {}

/// Covers: XA-03@v3, SW-03@v3, BRANCH-ERROR-OPAQUE-MEMBER-SOURCE-DOWNCAST, BRANCH-ERROR-CONSUMING-SINGLE-USE-RECOVERY
/// Contract: SeedHostReconcileError exposes typed borrows and opaque member-source downcasts for IdempotencyStore and SeedHostPort (returning None on other variants), and recovers unconsumed SeedHostSingleUseTicket or partitioned RecoveredSingleUseInputs by value.
/// Arrange: one IdempotencyStore error carrying SampleStoreSourceError plus a SingleUseCustodySlot input, one SeedHostPort error carrying SampleSeedHostMemberError plus an unconsumed SeedHostSingleUseTicket, and one Validation error.
/// Act: inspect error borrows and seed_host_lease_context, downcast both matching and non-matching error types, and consume each error via into_recovered_store_single_use_inputs / into_unconsumed_single_use_ticket.
/// Assert: typed error borrows and seed_host_lease_context return Some on matching arms, matching downcasts recover exact member errors, cross-type downcasts and non-matching variants return None, and consuming extractors equal expected single-use wrappers under constant-time PartialEq.
#[test]
fn reconcile_error_downcasts_opaque_sources_and_recovers_single_use_inputs() -> TestResult {
    // Arrange
    let store_source = SampleStoreSourceError("redb disk full");
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 8_usize,
    };
    let nonce_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_form),
            material: Some(SingleUseMaterial::Public(vec![0x3A_u8; 8])),
        });
    let expected_nonce_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_form),
            material: Some(SingleUseMaterial::Public(vec![0x3A_u8; 8])),
        });
    let raw_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(nonce_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(nonce_wrapper)),
    });
    let expected_recovered_store =
        build_recovered_single_use_inputs(RecoveredSingleUseInputsOverrides {
            raw_wrappers: Some(vec![build_recovered_raw_wrapper_slot(
                RecoveredRawWrapperSlotOverrides {
                    slot_index: Some(0_u16),
                    slot_form: Some(nonce_form),
                    wrapper: Some(expected_nonce_wrapper),
                },
            )]),
            ..Default::default()
        });
    let store_err = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(build_pre_custody_member_error_params(
            PreCustodyMemberErrorParamsOverrides {
                disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                source: Some(Box::new(store_source)),
                unconsumed_single_use_slots: Some(vec![raw_slot]),
            },
        )),
    ));

    let seed_source = build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
        detail: Some(String::from("rqbit timeout")),
    });
    let dep_alloc =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x6E_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let expected_dep_alloc =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x6E_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
            dep_alloc,
        )),
    });
    let expected_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
            expected_dep_alloc,
        )),
    });
    let lease_ctx = build_seed_host_lease_context(Default::default());
    let seed_err = SeedHostReconcileError::SeedHostPort {
        lease_context: lease_ctx,
        source: Box::new(SeedHostError::new(build_seed_host_error_params(
            SeedHostErrorParamsOverrides {
                operation: Some(Some(SeedHostOperationKind::UpdateHoldingPolicy)),
                cause: Some(SeedHostInfallibleCause::from_member_source(
                    SeedHostIdentifier::Rqbit,
                    seed_source.clone(),
                    SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                        unconsumed_single_use_ticket: Some(ticket),
                    },
                )),
            },
        ))),
    };
    let val_err = SeedHostReconcileError::Validation(
        SeedHostReconcileValidationError::SagaRunKeyScopeForbidden {
            scope_kind: IdempotencyScopeKind::SagaRun,
        },
    );

    // Act
    let store_has_store_err = store_err.idempotency_store_error().is_some();
    let store_has_seed_err = store_err.seed_host_error().is_some();
    let store_lease_ctx = store_err.seed_host_lease_context();
    let store_match_downcast = store_err
        .downcast_idempotency_store_member_source::<SampleStoreSourceError>()
        .copied();
    let store_wrong_type_downcast = store_err
        .downcast_idempotency_store_member_source::<SampleSeedHostMemberError>()
        .is_some();
    let store_cross_arm_downcast = store_err
        .downcast_seed_host_member_source::<SampleSeedHostMemberError>()
        .is_some();

    let seed_has_store_err = seed_err.idempotency_store_error().is_some();
    let seed_has_seed_err = seed_err.seed_host_error().is_some();
    let seed_lease_ctx = seed_err.seed_host_lease_context();
    let seed_match_downcast = seed_err
        .downcast_seed_host_member_source::<SampleSeedHostMemberError>()
        .cloned();
    let seed_wrong_type_downcast = seed_err
        .downcast_seed_host_member_source::<SampleStoreSourceError>()
        .is_some();
    let seed_cross_arm_downcast = seed_err
        .downcast_idempotency_store_member_source::<SampleStoreSourceError>()
        .is_some();

    let val_has_store_err = val_err.idempotency_store_error().is_some();
    let val_has_seed_err = val_err.seed_host_error().is_some();
    let val_lease_ctx = val_err.seed_host_lease_context();

    let recovered_store = store_err
        .into_recovered_store_single_use_inputs()
        .ok_or("expected recovered store inputs")?;
    let recovered_ticket = seed_err
        .into_unconsumed_single_use_ticket()
        .ok_or("expected recovered seed-host ticket")?;
    let val_ticket = val_err.into_unconsumed_single_use_ticket();
    let val_err_2 = SeedHostReconcileError::Validation(
        SeedHostReconcileValidationError::ZeroReconcileStartTimestamp,
    );
    let val_store_inputs = val_err_2.into_recovered_store_single_use_inputs();

    // Assert
    assert!(store_has_store_err);
    assert!(!store_has_seed_err);
    assert_eq!(store_lease_ctx, None);
    assert_eq!(store_match_downcast, Some(store_source));
    assert!(!store_wrong_type_downcast);
    assert!(!store_cross_arm_downcast);

    assert!(!seed_has_store_err);
    assert!(seed_has_seed_err);
    assert_eq!(seed_lease_ctx, Some(lease_ctx));
    assert_eq!(seed_match_downcast, Some(seed_source));
    assert!(!seed_wrong_type_downcast);
    assert!(!seed_cross_arm_downcast);

    assert!(!val_has_store_err);
    assert!(!val_has_seed_err);
    assert_eq!(val_lease_ctx, None);

    assert_eq!(recovered_store, expected_recovered_store);
    assert_eq!(recovered_ticket, expected_ticket);
    assert!(val_ticket.is_none());
    assert!(val_store_inputs.is_none());
    Ok(())
} // reconcile_error_downcasts_opaque_sources_and_recovers_single_use_inputs

/// Covers: XA-03@v3, SW-03@v3, BRANCH-ERROR-OUTER-EQUALITY-FORMATTING-AND-SOURCE
/// Contract: SeedHostReconcileError, SeedHostReconcileValidationError, SeedHostStoreRecordIntegrityError, and SeedHostReconcileOutputViolation implement structural outer PartialEq/Eq, secret-free Debug/Display, and exact Error::source chaining.
/// Arrange: equal and unequal pairs across reconcile errors, a SeedHostPort error carrying sentinel single-use ticket bytes, and errors with and without nested Error::source chains.
/// Act: compare pairs with PartialEq, format via Debug and Display, and inspect std::error::Error::source().
/// Assert: equal variants compare equal, distinct variants compare unequal, Display/Debug contain canonical names without raw ticket payload bytes, and Error::source returns None on UnselectedMember/Validation/None-boundary errors while exposing inner errors unchanged on Acceptance/IdempotencyStore/SeedHostPort/Some-boundary errors.
#[test]
fn reconcile_errors_implement_outer_equality_secret_free_formatting_and_source() {
    // Arrange
    let unselected_a = SeedHostReconcileError::UnselectedMember {
        identifier: SeedHostIdentifier::Owned,
        declared_member_id: None,
    };
    let unselected_b = SeedHostReconcileError::UnselectedMember {
        identifier: SeedHostIdentifier::Owned,
        declared_member_id: None,
    };
    let unselected_c = SeedHostReconcileError::UnselectedMember {
        identifier: SeedHostIdentifier::Owned,
        declared_member_id: Some(SeedHostIdentifier::Rqbit),
    };
    let val_err = SeedHostReconcileError::Validation(
        SeedHostReconcileValidationError::ReadOnlyOperationNotReconcilable {
            operation: SeedHostOperationKind::InspectArchive,
        },
    );
    let acc_err = SeedHostReconcileError::Acceptance(
        SeedHostCompositionRefusal::OperationNotAdmittedByScope {
            member_id: SeedHostIdentifier::Owned,
            operation: SeedHostOperationKind::PinCustody,
        },
    );
    let boundary_err =
        SeedHostBoundaryError::Declaration(SeedHostDeclarationError::ZeroDeduplicationIdentity);
    let integrity_none =
        build_seed_host_store_record_integrity_error(SeedHostStoreRecordIntegrityErrorOverrides {
            integrity_kind: Some(SeedHostStoreRecordIntegrityKind::NamespaceMismatch),
            boundary_source: Some(None),
            ..Default::default()
        });
    let integrity_some =
        build_seed_host_store_record_integrity_error(SeedHostStoreRecordIntegrityErrorOverrides {
            integrity_kind: Some(
                SeedHostStoreRecordIntegrityKind::DeduplicationIdentityDerivationFailed,
            ),
            boundary_source: Some(Some(boundary_err.clone())),
            ..Default::default()
        });
    let violation_none =
        build_seed_host_reconcile_output_violation(SeedHostReconcileOutputViolationOverrides {
            violation_kind: Some(SeedHostReconcileOutputViolationKind::OperationMismatch),
            boundary_source: Some(None),
            ..Default::default()
        });
    let violation_some =
        build_seed_host_reconcile_output_violation(SeedHostReconcileOutputViolationOverrides {
            violation_kind: Some(SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed),
            boundary_source: Some(Some(boundary_err.clone())),
            ..Default::default()
        });
    let store_err = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(build_pre_custody_refusal_error_params(
            PreCustodyRefusalErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                refusal: Some(IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                }),
                ..Default::default()
            },
        )),
    ));
    let sentinel_bytes = b"TICKET_RAW_PAYLOAD_SENTINEL_99".to_vec();
    let sentinel_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: sentinel_bytes.len(),
    };
    let sentinel_ticket_a = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(sentinel_form),
                material: Some(SingleUseMaterial::Public(sentinel_bytes.clone())),
            }),
        )),
    });
    let sentinel_ticket_b = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(sentinel_form),
                material: Some(SingleUseMaterial::Public(sentinel_bytes)),
            }),
        )),
    });
    let seed_err = SeedHostReconcileError::SeedHostPort {
        lease_context: build_seed_host_lease_context(Default::default()),
        source: Box::new(SeedHostError::new(build_seed_host_error_params(
            SeedHostErrorParamsOverrides {
                cause: Some(SeedHostInfallibleCause::UnselectedIdentifier {
                    identifier: SeedHostIdentifier::Rqbit,
                    attribute_member_id: true,
                    unconsumed_single_use_ticket: Some(sentinel_ticket_a),
                }),
                ..Default::default()
            },
        ))),
    };
    let seed_err_equal = SeedHostReconcileError::SeedHostPort {
        lease_context: build_seed_host_lease_context(Default::default()),
        source: Box::new(SeedHostError::new(build_seed_host_error_params(
            SeedHostErrorParamsOverrides {
                cause: Some(SeedHostInfallibleCause::UnselectedIdentifier {
                    identifier: SeedHostIdentifier::Rqbit,
                    attribute_member_id: true,
                    unconsumed_single_use_ticket: Some(sentinel_ticket_b),
                }),
                ..Default::default()
            },
        ))),
    };

    // Act
    let unselected_display = unselected_a.to_string();
    let val_display = val_err.to_string();
    let integrity_display = integrity_none.to_string();
    let violation_display = violation_none.to_string();
    let store_debug = format!("{store_err:?}");
    let seed_rendered = format!("{seed_err:?} | {seed_err}");

    // Assert — outer equality
    assert_eq!(unselected_a, unselected_b);
    assert_ne!(unselected_a, unselected_c);
    assert_ne!(unselected_a, val_err);
    assert_eq!(seed_err_equal, seed_err);

    // Assert — secret-free Display/Debug
    assert!(unselected_display.contains("owned"));
    assert!(val_display.contains("inspect_archive"));
    assert!(integrity_display.contains("namespace_mismatch"));
    assert!(violation_display.contains("operation_mismatch"));
    assert!(store_debug.contains("IdempotencyStore"));
    assert!(seed_rendered.contains("SeedHostPort"));
    assert!(!seed_rendered.contains("TICKET_RAW_PAYLOAD_SENTINEL"));

    // Assert — Error::source chaining
    assert!(unselected_a.source().is_none());
    assert!(val_err.source().is_none());
    assert!(
        SeedHostReconcileValidationError::ZeroReconcileStartTimestamp
            .source()
            .is_none()
    );
    assert_eq!(
        acc_err
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostCompositionRefusal>()),
        Some(&SeedHostCompositionRefusal::OperationNotAdmittedByScope {
            member_id: SeedHostIdentifier::Owned,
            operation: SeedHostOperationKind::PinCustody,
        })
    );
    assert!(
        store_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );
    assert!(
        seed_err
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostError>())
            .is_some()
    );
    assert!(integrity_none.source().is_none());
    assert_eq!(
        integrity_some
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostBoundaryError>()),
        Some(&boundary_err)
    );
    assert!(violation_none.source().is_none());
    assert_eq!(
        violation_some
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostBoundaryError>()),
        Some(&boundary_err)
    );
    assert!(
        SeedHostReconcileError::StoreRecordIntegrity(Box::new(integrity_some))
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostStoreRecordIntegrityError>())
            .is_some()
    );
    assert!(
        SeedHostReconcileError::EmittedOutputViolation(Box::new(violation_some))
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostReconcileOutputViolation>())
            .is_some()
    );
} // reconcile_errors_implement_outer_equality_secret_free_formatting_and_source
