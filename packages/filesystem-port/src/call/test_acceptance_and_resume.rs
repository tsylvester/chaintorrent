//! Unit tests for [`super::call_filesystem`] `ResumeByKey` atomic-write descriptor mismatches and pre-decode slot-form and stage-wide acceptance refusals.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemInputSlot, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemStagePlanParamsOverrides, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
    build_staging_temp_key_descriptor,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemRecoveredInputsOverrides, FilesystemRefusalDetail,
    FilesystemStageErrorContextOverrides, build_filesystem_error,
    build_filesystem_recovered_inputs, build_filesystem_stage_error_context,
};
use crate::port::{
    FilesystemFreshInputOverrides, FilesystemInvocationEnvelope,
    FilesystemPortCallPayloadOverrides, FilesystemResumeInputOverrides,
    FilesystemResumeOperationDirective, FilesystemSingleUseToken, FilesystemWritePayloadOverrides,
    SharedFilesystemPortRef, build_filesystem_fresh_input, build_filesystem_port_call_payload,
    build_filesystem_resume_input, build_filesystem_write_payload,
};

use super::test::poll_ready;
use super::{
    FilesystemCallParamsOverrides, MockFilesystemPortMode, MockFilesystemPortOverrides,
    build_call_filesystem_deps, build_filesystem_call_params, build_mock_filesystem_port,
    call_filesystem,
};

/// Covers: PR-04@v2, BRANCH-CALL-RESUME-ATOMIC-WRITE-DESCRIPTOR-MISMATCH
/// Contract: when ResumeByKey carries AtomicWrite disagreeing in replacement_policy or settled_output_custody with expected_input_forms.atomic_write_form(), call_filesystem returns ValueRefusal with ReceiptFormRefusal { expected_slot: AtomicWritePayload }.
/// Arrange: ProvisionalBackupSwap write stage plan, registered AdmitUnacceptedOrOutsideBound MockFilesystemPort, and ResumeByKey payload declaring CreateOrIdempotentMatch.
/// Act: invoke call_filesystem with the disagreeing ResumeByKey AtomicWrite directive.
/// Assert: returns Err(FilesystemError) matching ValueRefusal, ReceiptFormRefusal { expected_slot: AtomicWritePayload }, and None recovered inputs.
#[test]
fn call_filesystem_refuses_resume_atomic_write_descriptor_mismatch() {
    // Arrange
    let declaration = build_filesystem_declaration(Default::default());
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        mode: Some(MockFilesystemPortMode::AdmitUnacceptedOrOutsideBound),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(Some(token)),
        envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
            build_filesystem_resume_input(FilesystemResumeInputOverrides {
                directive: Some(FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key: build_staging_temp_key_descriptor(Default::default()),
                    replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                    settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                    optional_expected_byte_length: Some(35),
                }),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(Default::default());
    let expected_error = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                optional_idempotency_key: Some(Some(key)),
                optional_fencing_token: Some(Some(token)),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::ReceiptFormRefusal {
                expected_slot: FilesystemInputSlot::AtomicWritePayload,
            },
        )),
        optional_recovered_inputs: Some(None),
    });

    // Act
    let outcome = poll_ready(call_filesystem(&deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("mismatched ResumeByKey replacement_policy must fail");
    assert_eq!(actual_error, expected_error);
    assert!(actual_error.into_recovered_inputs().is_none());
} // call_filesystem_refuses_resume_atomic_write_descriptor_mismatch

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CALL-ACCEPTANCE-SLOT-FORM-REFUSAL
/// Contract: when accept_filesystem_stage rejects a slot-attributable descriptor mismatch, call_filesystem returns ValueRefusal with ReceiptFormRefusal naming composition_refusal.offending_slot() and recovers all unconsumed wrappers.
/// Arrange: ConfigurationStore write stage plan expecting FileReadWrite, registered AdmitUnacceptedOrOutsideBound MockFilesystemPort, and Fresh payload presenting ImmutableReadOnlyFile alongside a SingleUseWrapper.
/// Act: invoke call_filesystem with the mismatched PrincipalPermissionFormDescriptor payload.
/// Assert: returns Err(FilesystemError) matching ValueRefusal, ReceiptFormRefusal { expected_slot: PrincipalPermission }, and intact recovered SingleUseWrapper.
#[test]
fn call_filesystem_projects_slot_attributable_acceptance_refusal_and_recovers_wrappers() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 12,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        optional_single_use_input: Some(Some(su_form)),
        ..Default::default()
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::AdmitUnacceptedOrOutsideBound),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x9C_u8; 12])),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x9C_u8; 12])),
    });
    let expected_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0x9C_u8; 12])),
        });
    let payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(Some(token)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                principal_permission: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        ..Default::default()
                    },
                ))),
                optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(wrapper))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_error = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                optional_idempotency_key: Some(Some(key)),
                optional_fencing_token: Some(Some(token)),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::ReceiptFormRefusal {
                expected_slot: FilesystemInputSlot::PrincipalPermission,
            },
        )),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(vec![expected_wrapper]),
                ..Default::default()
            },
        ))),
    });

    // Act
    let outcome = poll_ready(call_filesystem(&deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("slot-form mismatch must fail closed");
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error
            .into_recovered_inputs()
            .expect("single-use wrapper must be recovered")
            .into_parts()
            .single_use_wrappers,
        vec![expected_wrapper_extract]
    );
} // call_filesystem_projects_slot_attributable_acceptance_refusal_and_recovers_wrappers

/// Covers: SI-05@v2, BRANCH-CALL-ACCEPTANCE-STAGE-WIDE-REFUSAL
/// Contract: when accept_filesystem_stage returns a stage-wide FilesystemCompositionRefusal with offending_slot() None, call_filesystem returns ValueRefusal boxing FilesystemCompositionRefusal unchanged and recovering unconsumed wrappers.
/// Arrange: CustodyKeyringStore member declaration, AdmitUnacceptedOrOutsideBound MockFilesystemPort, ConfigurationStore stage plan, and Fresh payload carrying a SingleUseWrapper.
/// Act: invoke call_filesystem across the out-of-scope stage plan.
/// Assert: returns Err(FilesystemError) matching ValueRefusal, reference-downcast HolderScopeMismatch { declared_scope: CustodyKeyringStore, requested_scope: ConfigurationStore }, and intact SingleUseWrapper recovery.
#[test]
fn call_filesystem_preserves_stage_wide_composition_refusal_and_recovers_wrappers() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: 12,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        optional_single_use_input: Some(Some(su_form)),
        ..Default::default()
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let custody_declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(custody_declaration.clone()),
        mode: Some(MockFilesystemPortMode::AdmitUnacceptedOrOutsideBound),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&custody_declaration, port_ref, Default::default());
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0xA1_u8; 12])),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0xA1_u8; 12])),
    });
    let expected_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0xA1_u8; 12])),
        });
    let payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(Some(token)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        ..Default::default()
                    },
                ))),
                optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(wrapper))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_refusal = FilesystemCompositionRefusal::HolderScopeMismatch {
        declared_scope: FilesystemHolderScope::CustodyKeyringStore,
        requested_scope: FilesystemHolderScope::ConfigurationStore,
    };
    let expected_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                optional_idempotency_key: Some(Some(key)),
                optional_fencing_token: Some(Some(token)),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_refusal.clone(),
        ))),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(vec![expected_wrapper]),
                ..Default::default()
            },
        ))),
    });

    // Act
    let outcome = poll_ready(call_filesystem(&deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("holder scope mismatch must fail closed");
    assert_eq!(actual_error, expected_outer);
    assert_eq!(
        actual_error.downcast_member_source_ref::<FilesystemCompositionRefusal>(),
        Some(&expected_refusal)
    );
    assert_eq!(
        actual_error
            .into_recovered_inputs()
            .expect("single-use wrapper must be recovered")
            .into_parts()
            .single_use_wrappers,
        vec![expected_wrapper_extract]
    );
} // call_filesystem_preserves_stage_wide_composition_refusal_and_recovers_wrappers
