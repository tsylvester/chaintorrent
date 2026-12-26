//! Unit tests for [`super::call_filesystem`] receipt decoders, byte ceilings, cross-slot value checks, port error propagation, post-invoke output conformance, successful dispatch, and [`super::FilesystemCallValidationError`] diagnostics.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{build_fencing_token, build_stage_idempotency_key};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdFormDescriptor, PrincipalIdReceiptParamsOverrides,
    arb_malformed_principal_id, build_principal_id_receipt_params,
};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
    build_staging_temp_key_descriptor,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemRecoveredInputsOverrides, FilesystemStageErrorContextOverrides,
    build_filesystem_error, build_filesystem_recovered_inputs,
    build_filesystem_stage_error_context,
};
use crate::port::{
    FilesystemFreshInputOverrides, FilesystemInvocationEnvelope,
    FilesystemPortCallPayloadOverrides, FilesystemResumeInputOverrides,
    FilesystemResumeOperationDirective, FilesystemSingleUseToken, FilesystemTargetPathOverrides,
    FilesystemTargetPathSpec, FilesystemWriteContent, FilesystemWritePayloadOverrides,
    SharedFilesystemPortRef, build_filesystem_fresh_input, build_filesystem_port_call_payload,
    build_filesystem_resume_input, build_filesystem_target_path, build_filesystem_write_payload,
    build_scoped_relative_path,
};

use super::test::poll_ready;
use super::{
    FilesystemCallParamsOverrides, FilesystemCallValidationError, MockFilesystemPortMode,
    MockFilesystemPortOverrides, build_call_filesystem_deps, build_filesystem_call_params,
    build_mock_filesystem_port, call_filesystem,
};

/// Covers: SI-05@v3, BRANCH-CALL-IDENTITY-PARTITION-RECEIPT-DECODE-REFUSAL
/// Contract: when accept_filesystem_stage admits an IdentityPartitioned path whose PrincipalId or DeploymentId fails decode_receipt, call_filesystem returns ValueRefusal preserving DeploymentIdentityError unchanged and recovering unconsumed wrappers.
/// Arrange: CustodyKeyringStore IdentityPartitioned stage plan, AdmitMalformedOrMismatchedValue MockFilesystemPort, malformed EvmBytes20 PrincipalId from arb_malformed_principal_id, and SingleUseWrapper token.
/// Act: invoke call_filesystem with the malformed IdentityPartitioned target path.
/// Assert: returns Err(FilesystemError) matching ValueRefusal, reference-downcast DeploymentIdentityError, and intact SingleUseWrapper recovery.
#[test]
fn call_filesystem_refuses_malformed_identity_partition_product_and_recovers_wrappers() {
    // Arrange
    let mut runner = TestRunner::new(Config::with_cases(4));
    let malformed_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed PrincipalId tree")
        .current();
    let expected_identity_error = malformed_principal
        .decode_receipt(build_principal_id_receipt_params(
            PrincipalIdReceiptParamsOverrides {
                accepted_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            },
        ))
        .expect_err("malformed PrincipalId must fail decode_receipt");
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let path_form = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        optional_deployment_form: None,
        max_relative_depth: 4,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        optional_single_use_input: Some(Some(su_form)),
        ..Default::default()
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(write_form.target_permission()),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                merkle_root_form: Some(None),
            },
        )),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        admitted_path_forms: Some(BTreeSet::from([path_form])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::AdmitMalformedOrMismatchedValue),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let target_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            principal_id: malformed_principal.clone(),
            optional_deployment_id: None,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0xB2_u8; 16])),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0xB2_u8; 16])),
    });
    let expected_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0xB2_u8; 16])),
        });
    let payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(Some(token)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                target_path: Some(target_path),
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
    let expected_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
                operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                optional_idempotency_key: Some(Some(key)),
                optional_fencing_token: Some(Some(token)),
                optional_principal_id: Some(Some(malformed_principal)),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_identity_error.clone(),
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
    let actual_error = outcome.expect_err("malformed PrincipalId must fail closed");
    assert_eq!(actual_error, expected_outer);
    assert_eq!(
        actual_error.downcast_member_source_ref::<DeploymentIdentityError>(),
        Some(&expected_identity_error)
    );
    assert_eq!(
        actual_error
            .into_recovered_inputs()
            .expect("single-use wrapper must be recovered")
            .into_parts()
            .single_use_wrappers,
        vec![expected_wrapper_extract]
    );
} // call_filesystem_refuses_malformed_identity_partition_product_and_recovers_wrappers

/// Covers: PR-04@v3, BRANCH-CALL-WRITE-OR-RESUME-PAYLOAD-CEILING-OR-SECRET-CUSTODY-REFUSAL@v2
/// Contract: when a Fresh write payload or ResumeByKey expected byte length exceeds AtomicWriteFormDescriptor::max_payload_bytes or FilesystemStagePlanParams::max_io_bytes, call_filesystem returns ValueRefusal carrying WritePayloadBytesExceedStageCeiling or ResumeExpectedBytesExceedStageCeiling and recovers any unconsumed wrappers.
/// Arrange: ConfigurationStore write stage plan capped at 32 bytes, Fresh payload carrying 33 bytes with a SingleUseWrapper, and ResumeByKey payload expecting 33 bytes.
/// Act: invoke call_filesystem on the oversized Fresh payload and oversized ResumeByKey payload.
/// Assert: Fresh returns WritePayloadBytesExceedStageCeiling { actual_bytes: 33, declared_write_max_bytes: 32, stage_max_io_bytes: 32 } with recovered SingleUseWrapper, and ResumeByKey returns ResumeExpectedBytesExceedStageCeiling { expected_bytes: 33, declared_write_max_bytes: 32, stage_max_io_bytes: 32 } with None recovery.
#[test]
fn call_filesystem_refuses_oversized_fresh_and_resume_write_payloads() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        optional_single_use_input: Some(Some(su_form)),
        max_payload_bytes: Some(32),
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
        max_io_bytes: Some(32),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0xC3_u8; 16])),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0xC3_u8; 16])),
    });
    let expected_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0xC3_u8; 16])),
        });
    let fresh_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(Some(token)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(vec![
                            0x11_u8;
                            33
                        ])),
                    },
                ))),
                optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(wrapper))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let resume_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(Some(token)),
        envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
            build_filesystem_resume_input(FilesystemResumeInputOverrides {
                directive: Some(FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key: build_staging_temp_key_descriptor(Default::default()),
                    replacement_policy: write_form.replacement_policy(),
                    settled_output_custody: write_form.settled_output_custody(),
                    optional_expected_byte_length: Some(33),
                }),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_fresh_member =
        FilesystemCallValidationError::WritePayloadBytesExceedStageCeiling {
            actual_bytes: 33,
            declared_write_max_bytes: 32,
            stage_max_io_bytes: 32,
        };
    let expected_resume_member =
        FilesystemCallValidationError::ResumeExpectedBytesExceedStageCeiling {
            expected_bytes: 33,
            declared_write_max_bytes: 32,
            stage_max_io_bytes: 32,
        };
    let expected_fresh_outer = build_filesystem_error(FilesystemErrorOverrides {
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
            expected_fresh_member.clone(),
        ))),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(vec![expected_wrapper]),
                ..Default::default()
            },
        ))),
    });

    let expected_resume_outer = build_filesystem_error(FilesystemErrorOverrides {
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
            expected_resume_member.clone(),
        ))),
        optional_recovered_inputs: Some(None),
    });

    // Act
    let fresh_outcome = poll_ready(call_filesystem(&deps, params, fresh_payload));
    let resume_outcome = poll_ready(call_filesystem(&deps, params, resume_payload));

    // Assert
    let fresh_err = fresh_outcome.expect_err("33-byte write payload must exceed 32-byte ceiling");
    assert_eq!(fresh_err, expected_fresh_outer);
    assert_eq!(
        fresh_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&expected_fresh_member)
    );
    assert_eq!(
        fresh_err
            .into_recovered_inputs()
            .expect("single-use wrapper must be recovered")
            .into_parts()
            .single_use_wrappers,
        vec![expected_wrapper_extract]
    );
    let resume_err = resume_outcome.expect_err("33-byte resume length must exceed 32-byte ceiling");
    assert_eq!(resume_err, expected_resume_outer);
    assert_eq!(
        resume_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&expected_resume_member)
    );
    assert!(resume_err.into_recovered_inputs().is_none());
} // call_filesystem_refuses_oversized_fresh_and_resume_write_payloads
