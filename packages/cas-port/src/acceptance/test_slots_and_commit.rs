//! Unit tests for single-use ticket guards and deterministic unexpected/missing input-slot layout rules in [`super`].

use crate::declaration::{
    CasFinalityMode, CasInputSlotFormsOverrides, CasInputSlotName,
    CasMemberDeclarationConstructorParamsOverrides, CasOperationKind, CasStagePlanParamsOverrides,
    build_cas_input_slot_forms, build_cas_member_declaration, build_cas_stage_plan_params,
};
use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};

use super::accept_cas_forms;
use super::interface::CasCompositionRefusal;
use super::mock::{
    CasAcceptanceParamsOverrides, CasAcceptancePayloadOverrides, build_cas_acceptance_deps,
    build_cas_acceptance_params, build_cas_acceptance_payload,
};

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-SECRET-SINGLE-USE-TICKET
/// Contract: accept_cas_forms refuses all three secret-bearing SingleUseFormDescriptor variants with SecretSingleUseTicketForbidden ahead of per-operation slot checks even on read-only operations.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped secret descriptors tested across CommitArtifact and ServeHit (where SingleUseTicket is otherwise forbidden).
/// Act: invoke accept_cas_forms on each secret single-use descriptor.
/// Assert: every call returns Err(SecretSingleUseTicketForbidden { single_use_form, secret_form }).
#[test]
fn accept_cas_forms_refuses_secret_single_use_tickets_ahead_of_slot_layout_checks() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret_tickets = [
        SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseFormDescriptor::EntitlementScoped { secret_form },
    ];
    let ops = [
        (
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            true,
            true,
        ),
        (CasOperationKind::ServeHit, None, false, false),
    ];

    // Act & Assert
    for (operation, requested_finality, finalizer_wired, compensation_wired) in ops {
        for single_use_form in secret_tickets {
            // Arrange
            let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(operation),
                    requested_finality: Some(requested_finality),
                    finalizer_wired: Some(finalizer_wired),
                    compensation_wired: Some(compensation_wired),
                    ..Default::default()
                })),
                ..Default::default()
            });
            let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
                input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                    single_use_ticket_form: Some(Some(single_use_form)),
                    ..Default::default()
                })),
                ..Default::default()
            });

            // Act
            let outcome = accept_cas_forms(&deps, params, payload);

            // Assert
            assert_eq!(
                outcome,
                Err(CasCompositionRefusal::SecretSingleUseTicketForbidden {
                    single_use_form,
                    secret_form,
                })
            );
        }
    }
} // accept_cas_forms_refuses_secret_single_use_tickets_ahead_of_slot_layout_checks

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-SINGLE-USE-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_cas_forms refuses PublicUnscoped single-use tickets whose declared_byte_length is 0 or exceeds MAX_SINGLE_USE_BYTE_LENGTH.
/// Arrange: PublicUnscoped descriptors with declared_byte_length = 0 and 8_388_609 (MAX_SINGLE_USE_BYTE_LENGTH + 1) on InspectCachePolicy and CommitArtifact.
/// Act: invoke accept_cas_forms on both out-of-bounds lengths.
/// Assert: returns Err(SingleUseTicketByteLengthOutOfBounds) carrying declared_byte_length and inclusive protocol bounds.
#[test]
fn accept_cas_forms_refuses_out_of_bounds_public_single_use_ticket_lengths() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let oversized_len = 8_388_609_usize;
    let cases = [
        (
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            true,
            true,
            0_usize,
        ),
        (
            CasOperationKind::InspectCachePolicy,
            None,
            false,
            false,
            oversized_len,
        ),
    ];

    // Act & Assert
    for (
        operation,
        requested_finality,
        finalizer_wired,
        compensation_wired,
        declared_byte_length,
    ) in cases
    {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                requested_finality: Some(requested_finality),
                finalizer_wired: Some(finalizer_wired),
                compensation_wired: Some(compensation_wired),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ticket = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length,
        };
        let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                single_use_ticket_form: Some(Some(ticket)),
                ..Default::default()
            })),
            ..Default::default()
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                CasCompositionRefusal::SingleUseTicketByteLengthOutOfBounds {
                    declared_byte_length,
                    min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                    max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
                }
            )
        );
    }
} // accept_cas_forms_refuses_out_of_bounds_public_single_use_ticket_lengths

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-PUBLIC-SINGLE-USE-UNADMITTED
/// Contract: accept_cas_forms refuses a bounded PublicUnscoped ticket on CommitArtifact, PinProject, UnpinProject, and EnforceQuotaEviction when declaration.admits_public_single_use_input() is false.
/// Arrange: member declaration with admits_public_single_use_input = false paired with each of the four ticket-capable operations carrying a 32-byte PublicUnscoped ticket.
/// Act: invoke accept_cas_forms on each operation.
/// Assert: every call returns Err(PublicSingleUseTicketNotAdmittedByMember { single_use_form }).
#[test]
fn accept_cas_forms_refuses_public_single_use_ticket_when_member_disables_it() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let declaration =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
            admits_public_single_use_input: Some(false),
            ..Default::default()
        });
    let ticket = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 32,
    };
    let cases = [
        (
            CasOperationKind::CommitArtifact,
            CasFinalityMode::Compensable,
            true,
            true,
        ),
        (
            CasOperationKind::PinProject,
            CasFinalityMode::Compensable,
            true,
            true,
        ),
        (
            CasOperationKind::UnpinProject,
            CasFinalityMode::Compensable,
            true,
            true,
        ),
        (
            CasOperationKind::EnforceQuotaEviction,
            CasFinalityMode::Resumable,
            false,
            false,
        ),
    ];

    // Act & Assert
    for (operation, finality, finalizer_wired, compensation_wired) in cases {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            declaration: Some(declaration.clone()),
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                requested_finality: Some(Some(finality)),
                finalizer_wired: Some(finalizer_wired),
                compensation_wired: Some(compensation_wired),
                ..Default::default()
            })),
        });
        let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                single_use_ticket_form: Some(Some(ticket)),
                ..Default::default()
            })),
            ..Default::default()
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                CasCompositionRefusal::PublicSingleUseTicketNotAdmittedByMember {
                    single_use_form: ticket,
                }
            )
        );
    }
} // accept_cas_forms_refuses_public_single_use_ticket_when_member_disables_it

/// Covers: IC-05, PR-06, BRANCH-ACCEPT-REFUSE-UNEXPECTED-INPUT-SLOT
/// Contract: accept_cas_forms refuses forbidden input slots in deterministic order: SingleUseTicket (when forbidden), TargetRoot (when forbidden), TarballOutboard, TarballVerifiedSlice, CommitProvenance, ProjectPin.
/// Arrange: ServeHit, InspectCachePolicy, FinalizeCommit, CompensateCommit, PinProject, and EnforceQuotaEviction payloads probing every precedence step of forbidden slot order.
/// Act: invoke accept_cas_forms on each forbidden slot configuration.
/// Assert: every call returns Err(UnexpectedInputSlot { operation, slot }) naming the earliest forbidden slot populated.
#[test]
fn accept_cas_forms_refuses_unexpected_input_slots_in_deterministic_order() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let valid_ticket = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };

    let cases = [
        (
            CasOperationKind::ServeHit,
            None,
            None,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                single_use_ticket_form: Some(Some(valid_ticket)),
                ..Default::default()
            }),
            CasInputSlotName::SingleUseTicket,
        ),
        (
            CasOperationKind::InspectCachePolicy,
            None,
            None,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                single_use_ticket_form: Some(Some(valid_ticket)),
                ..Default::default()
            }),
            CasInputSlotName::SingleUseTicket,
        ),
        (
            CasOperationKind::InspectCachePolicy,
            None,
            None,
            build_cas_input_slot_forms(Default::default()),
            CasInputSlotName::TargetRoot,
        ),
        (
            CasOperationKind::FinalizeCommit,
            Some(CasFinalityMode::Resumable),
            Some(IdempotencyScopeKind::SagaFinalizer),
            build_cas_input_slot_forms(Default::default()),
            CasInputSlotName::TarballOutboard,
        ),
        (
            CasOperationKind::CompensateCommit,
            Some(CasFinalityMode::Resumable),
            Some(IdempotencyScopeKind::SagaCompensation),
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::TarballVerifiedSlice,
        ),
        (
            CasOperationKind::ServeHit,
            None,
            None,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::CommitProvenance,
        ),
        (
            CasOperationKind::PinProject,
            Some(CasFinalityMode::Resumable),
            Some(IdempotencyScopeKind::StageExecution),
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::CommitProvenance,
        ),
        (
            CasOperationKind::EnforceQuotaEviction,
            Some(CasFinalityMode::Resumable),
            Some(IdempotencyScopeKind::StageExecution),
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(None),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::ProjectPin,
        ),
    ];

    // Act & Assert
    for (operation, requested_finality, scope, input_forms, expected_slot) in cases {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                requested_finality: Some(requested_finality),
                finalizer_wired: Some(false),
                compensation_wired: Some(false),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            requested_execution_scope: Some(scope),
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(CasCompositionRefusal::UnexpectedInputSlot {
                operation,
                slot: expected_slot,
            }),
            "operation={} slot={}",
            operation.name(),
            expected_slot.name(),
        );
    }
} // accept_cas_forms_refuses_unexpected_input_slots_in_deterministic_order

/// Covers: IC-05, PR-04, PR-05, PR-06, BRANCH-ACCEPT-REFUSE-MISSING-REQUIRED-INPUT-SLOT
/// Contract: accept_cas_forms refuses missing required input slots in deterministic order across CommitArtifact, FinalizeCommit, ServeHit, PinProject, and UnpinProject.
/// Arrange: payloads omitting each required slot one by one in declared slot order.
/// Act: invoke accept_cas_forms on each incomplete slot bundle.
/// Assert: every call returns Err(MissingRequiredInputSlot { operation, slot }) matching the first missing required slot.
#[test]
fn accept_cas_forms_refuses_missing_required_input_slots_in_order() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());

    let cases = [
        (
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            true,
            true,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(None),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::TargetRoot,
        ),
        (
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            true,
            true,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::TarballOutboard,
        ),
        (
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            true,
            true,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::TarballVerifiedSlice,
        ),
        (
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            true,
            true,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                commit_provenance_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::CommitProvenance,
        ),
        (
            CasOperationKind::FinalizeCommit,
            Some(CasFinalityMode::Resumable),
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(None),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::TargetRoot,
        ),
        (
            CasOperationKind::ServeHit,
            None,
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(None),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::TargetRoot,
        ),
        (
            CasOperationKind::PinProject,
            Some(CasFinalityMode::Resumable),
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(None),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::TargetRoot,
        ),
        (
            CasOperationKind::UnpinProject,
            Some(CasFinalityMode::Resumable),
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            }),
            CasInputSlotName::ProjectPin,
        ),
    ];

    // Act & Assert
    for (
        operation,
        requested_finality,
        finalizer_wired,
        compensation_wired,
        input_forms,
        expected_slot,
    ) in cases
    {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                requested_finality: Some(requested_finality),
                finalizer_wired: Some(finalizer_wired),
                compensation_wired: Some(compensation_wired),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            requested_execution_scope: Some(None),
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(CasCompositionRefusal::MissingRequiredInputSlot {
                operation,
                slot: expected_slot,
            }),
            "operation={} slot={}",
            operation.name(),
            expected_slot.name(),
        );
    }
} // accept_cas_forms_refuses_missing_required_input_slots_in_order
