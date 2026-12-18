//! Unit tests for secret-free metadata-only formatting, `test-support` constant-time equality, [`super::FilesystemPortError`] and [`super::FilesystemFreshInputError`] diagnostics/slot attribution/recovery, and all `build_*` builders and `arb_*` `proptest` strategies.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, TestRunner};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationError, FilesystemHolderScope,
    FilesystemInputSlot, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor, arb_filesystem_stage_plan_params,
    build_atomic_write_form_descriptor,
};

use super::{
    FilesystemFreshInputErrorOverrides, FilesystemFreshInputOverrides,
    FilesystemInvocationEnvelope, FilesystemOutputOverrides, FilesystemPortCallPayloadOverrides,
    FilesystemPortDomain, FilesystemPortError, FilesystemReadContent, FilesystemReadEntryOverrides,
    FilesystemReadOutcome, FilesystemSingleUseToken, FilesystemWriteContent,
    FilesystemWritePayloadOverrides, arb_filesystem_fresh_input_for_plan,
    arb_filesystem_output_for_plan, arb_filesystem_resume_input_for_plan,
    arb_filesystem_target_path, arb_filesystem_write_payload, arb_scoped_relative_path,
    build_filesystem_atomic_write_outcome, build_filesystem_atomic_write_outcome_params,
    build_filesystem_fresh_input, build_filesystem_fresh_input_error,
    build_filesystem_fresh_input_params, build_filesystem_fresh_input_parts,
    build_filesystem_output, build_filesystem_output_params, build_filesystem_port_call_params,
    build_filesystem_port_call_payload, build_filesystem_read_entry,
    build_filesystem_read_entry_params, build_filesystem_received_slot_descriptors,
    build_filesystem_resume_input, build_filesystem_resume_input_params,
    build_filesystem_target_path, build_filesystem_target_path_params,
    build_filesystem_write_payload, build_filesystem_write_payload_params,
    build_scoped_relative_path, build_scoped_relative_path_params,
};

/// Covers: SI-05@v2, BRANCH-METADATA-ONLY-FORMAT-AND-CONFIGURATION-EQUALITY
/// Contract: Debug and Display across FilesystemWriteContent, FilesystemWritePayload, FilesystemFreshInput, FilesystemInvocationEnvelope, FilesystemPortCallPayload, FilesystemReadContent, and FilesystemOutput emit metadata only without raw payload or secret bytes, and test-support PartialEq compares byte slices directly and secret/single-use wrappers in constant time.
/// Arrange: public buffers containing "RAW_PUBLIC_MARKER_ALPHA" and CustodyProtectedSecret/SingleUseWrapper instances containing "RAW_SECRET_MARKER_OMEGA" across write payloads, fresh envelopes, call payloads, read contents, and outputs.
/// Act: render Debug and Display strings on all seven types and compare matching and differing instances via PartialEq.
/// Assert: zero formatted strings contain "RAW_PUBLIC_MARKER_ALPHA" or "RAW_SECRET_MARKER_OMEGA", matching instances compare equal, and differing secret/public/variant instances compare unequal.
#[test]
fn boundary_payloads_envelopes_and_outputs_format_metadata_only_and_compare_cleanly() {
    // Arrange
    let pub_marker = b"RAW_PUBLIC_MARKER_ALPHA".to_vec();
    let sec_marker = b"RAW_SECRET_MARKER_OMEGA!".to_vec();
    let sec_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: sec_marker.len(),
    };
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(sec_form),
        secret_bytes: Some(sec_marker),
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(sec_form),
        secret_bytes: Some(vec![0x99_u8; sec_form.declared_byte_length()]),
    });
    let sec_write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
            secret_form: sec_form,
        }),
        max_payload_bytes: Some(24_u64),
        ..Default::default()
    });
    let write_content_pub = FilesystemWriteContent::PublicOrAtRestCiphertext(pub_marker.clone());
    let write_content_sec_a = FilesystemWriteContent::CustodyProtectedSecret(secret_a.clone());
    let write_content_sec_b = FilesystemWriteContent::CustodyProtectedSecret(secret_b.clone());

    let write_payload_a = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(sec_write_form),
        content: Some(write_content_sec_a.clone()),
    });
    let write_payload_b = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(sec_write_form),
        content: Some(write_content_sec_b),
    });
    let token_a = FilesystemSingleUseToken::Wrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: pub_marker.len(),
            }),
            material: Some(SingleUseMaterial::Public(pub_marker.clone())),
        },
    ));
    let fresh_a = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        optional_write_payload: Some(Some(write_payload_a.clone())),
        optional_single_use_token: Some(Some(token_a)),
        ..Default::default()
    });
    let call_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        envelope: Some(FilesystemInvocationEnvelope::Fresh(fresh_a)),
        ..Default::default()
    });

    let read_dir = FilesystemReadContent::DirectoryMetadataOnly;
    let read_pub = FilesystemReadContent::PublicOrAtRestCiphertext(pub_marker);
    let read_sec_a = FilesystemReadContent::CustodyProtectedSecret(secret_a.clone());
    let read_sec_b = FilesystemReadContent::CustodyProtectedSecret(secret_b);
    let read_output_form = build_filesystem_output(Default::default()).output_form();
    let read_plan_form = crate::declaration::build_filesystem_output_form_descriptor(
        crate::declaration::FilesystemOutputFormDescriptorOverrides {
            plan_params: Some(crate::declaration::build_filesystem_stage_plan_params(
                crate::declaration::FilesystemStagePlanParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                    expected_input_forms: Some(
                        crate::declaration::build_filesystem_input_slot_forms(
                            crate::declaration::FilesystemInputSlotFormsOverrides {
                                atomic_write_form: Some(None),
                                ..Default::default()
                            },
                        ),
                    ),
                    effect_declaration: Some(
                        crate::declaration::FilesystemEffectDeclaration::ReadOnly {
                            can_refuse_after_admission: true,
                        },
                    ),
                    max_io_bytes: Some(1_024_u64),
                    ..Default::default()
                },
            )),
        },
    );
    let output_with_secret = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(read_plan_form),
        detail: Some(super::FilesystemOperationOutput::ReadEntry(
            FilesystemReadOutcome::Present(build_filesystem_read_entry(
                FilesystemReadEntryOverrides {
                    byte_length: Some(24_u64),
                    content: Some(FilesystemReadContent::CustodyProtectedSecret(secret_a)),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });

    // Act
    let rendered = [
        format!("{write_content_pub:?}"),
        format!("{write_content_pub}"),
        format!("{write_content_sec_a:?}"),
        format!("{write_content_sec_a}"),
        format!("{write_payload_a:?}"),
        format!("{write_payload_a}"),
        format!("{call_payload:?}"),
        format!("{call_payload}"),
        format!("{read_dir:?}"),
        format!("{read_dir}"),
        format!("{read_pub:?}"),
        format!("{read_pub}"),
        format!("{read_sec_a:?}"),
        format!("{read_sec_a}"),
        format!("{output_with_secret:?}"),
        format!("{output_with_secret}"),
        format!("{read_output_form:?}"),
    ];

    // Assert
    for text in &rendered {
        assert!(
            !text.contains("RAW_PUBLIC_MARKER_ALPHA"),
            "leaked raw public payload marker in: {text}"
        );
        assert!(
            !text.contains("RAW_SECRET_MARKER_OMEGA"),
            "leaked raw secret marker in: {text}"
        );
    }
    assert_eq!(write_content_pub, write_content_pub.clone());
    assert_ne!(write_content_pub, write_content_sec_a);
    assert_eq!(write_payload_a, write_payload_a.clone());
    assert_ne!(write_payload_a, write_payload_b);
    assert_eq!(read_dir, FilesystemReadContent::DirectoryMetadataOnly);
    assert_ne!(read_dir, read_pub);
    assert_eq!(read_sec_a, read_sec_a.clone());
    assert_ne!(read_sec_a, read_sec_b);
    assert_eq!(output_with_secret, output_with_secret.clone());
} // boundary_payloads_envelopes_and_outputs_format_metadata_only_and_compare_cleanly

/// Covers: SI-05@v2, PR-04@v2, BRANCH-PORT-ERROR-AND-FRESH-INPUT-ERROR-DIAGNOSTICS-AND-RECOVERY
/// Contract: FilesystemPortError and FilesystemFreshInputError format secret-free Display diagnostics, chain Error::source accurately, attribute slot-specific errors in offending_slot, and recover unconsumed wrappers on into_recovered_inputs.
/// Arrange: representative variants of FilesystemPortError (including Declaration and local slot/non-slot variants) and a FilesystemFreshInputError carrying recovered single-use inputs with secret marker bytes.
/// Act: format Display, inspect Error::source and offending_slot across the error variants, and extract recovered inputs from FilesystemFreshInputError.
/// Assert: every Display string is non-empty and secret-free, Declaration exposes Some(source) while local variants return None, offending_slot projects exact Some(FilesystemInputSlot) or None, and FilesystemFreshInputError exposes &reason as source and moves recovered wrappers out intact.
#[test]
fn port_error_and_fresh_input_error_surface_sources_slot_attributions_and_recovered_inputs() {
    // Arrange
    let decl_inner = FilesystemDeclarationError::EmptyAdmittedOperations;
    let decl_perm_inner =
        FilesystemDeclarationError::RootDirectoryRequiresDirectoryExclusivePermission {
            actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        };
    let decl_single_use_inner = FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::PieceGroupKey,
    };
    let decl_slot_inner = FilesystemDeclarationError::MissingRequiredMerkleRootForm {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
    };
    let error_cases = [
        (
            FilesystemPortError::Declaration(decl_inner.clone()),
            true,
            None,
        ),
        (
            FilesystemPortError::Declaration(decl_perm_inner),
            true,
            Some(FilesystemInputSlot::PrincipalPermission),
        ),
        (
            FilesystemPortError::Declaration(decl_single_use_inner),
            true,
            Some(FilesystemInputSlot::SingleUseToken),
        ),
        (
            FilesystemPortError::Declaration(decl_slot_inner),
            true,
            Some(FilesystemInputSlot::MerkleCommitmentRoot),
        ),
        (
            FilesystemPortError::UnknownIdentifierName {
                domain: FilesystemPortDomain::EntryKind,
                unrecognized_name: "symlink".to_owned(),
            },
            false,
            None,
        ),
        (
            FilesystemPortError::UnknownWireCode {
                domain: FilesystemPortDomain::EntryKind,
                wire_code: 0_u8,
            },
            false,
            None,
        ),
        (
            FilesystemPortError::RelativePathCollidesWithStagingDirectory,
            false,
            Some(FilesystemInputSlot::TargetPath),
        ),
        (
            FilesystemPortError::StagingKeyScopeMismatch {
                expected_scope: IdempotencyScopeKind::StageExecution,
                actual_scope: IdempotencyScopeKind::SagaFinalizer,
            },
            false,
            Some(FilesystemInputSlot::TargetPath),
        ),
        (
            FilesystemPortError::WritePayloadExceedsAbsoluteMaximum {
                actual_bytes: 300_000_000,
                max_bytes: 268_435_456,
            },
            false,
            Some(FilesystemInputSlot::AtomicWritePayload),
        ),
        (
            FilesystemPortError::ContentAddressedResumeRequiresMerkleRoot {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
            },
            false,
            Some(FilesystemInputSlot::MerkleCommitmentRoot),
        ),
        (
            FilesystemPortError::MemoryOnlyReadSecretFormRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
            false,
            None,
        ),
        (
            FilesystemPortError::SingleUseCustodyReceiptMismatch {
                settled_output_custody: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
                has_commit_receipt: false,
            },
            false,
            None,
        ),
        (
            FilesystemPortError::OutputPathFormMismatch {
                expected_path_form: FilesystemPathFormDescriptor::RootDirectory {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    includes_same_volume_staging_dir: false,
                },
                actual_path_form: FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: 2_u8,
                },
            },
            false,
            None,
        ),
    ];

    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 20,
        }),
        secret_bytes: Some(b"ERR_SECRET_MARKER_77".to_vec()),
    });
    let expected_secret = secret.clone();
    let expected_default_wrapper = build_single_use_wrapper(Default::default());
    let expected_err_wrapper = build_single_use_wrapper(Default::default());
    let recovered = crate::error::build_filesystem_recovered_inputs(
        crate::error::FilesystemRecoveredInputsOverrides {
            optional_custody_secret_payload: Some(Some(secret)),
            ..Default::default()
        },
    );
    let expected_recovered = crate::error::build_filesystem_recovered_inputs(
        crate::error::FilesystemRecoveredInputsOverrides {
            single_use_wrappers: Some(vec![expected_err_wrapper]),
            optional_custody_secret_payload: Some(Some(expected_secret.clone())),
            ..Default::default()
        },
    );
    let fresh_err = build_filesystem_fresh_input_error(FilesystemFreshInputErrorOverrides {
        optional_recovered_inputs: Some(Some(recovered)),
        ..Default::default()
    });
    let expected_fresh_err =
        build_filesystem_fresh_input_error(FilesystemFreshInputErrorOverrides {
            optional_recovered_inputs: Some(Some(expected_recovered)),
            ..Default::default()
        });

    // Act
    let fresh_err_dbg = format!("{fresh_err:?}");
    let fresh_err_disp = format!("{fresh_err}");
    let fresh_err_has_source = fresh_err.source().is_some();

    // Assert
    for (err, expect_source, expected_slot) in &error_cases {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert_eq!(err.source().is_some(), *expect_source);
        assert_eq!(err.offending_slot(), *expected_slot);
    }
    assert_eq!(
        FilesystemPortError::Declaration(decl_inner.clone())
            .source()
            .and_then(|src| src.downcast_ref::<FilesystemDeclarationError>()),
        Some(&decl_inner)
    );
    assert_eq!(fresh_err, expected_fresh_err);
    assert!(fresh_err_has_source);
    assert!(!fresh_err_dbg.contains("ERR_SECRET_MARKER_77"));
    assert!(!fresh_err_disp.contains("ERR_SECRET_MARKER_77"));
    let extracted_parts = fresh_err
        .into_recovered_inputs()
        .expect("recovered inputs extracted intact")
        .into_parts();
    assert_eq!(
        extracted_parts.single_use_wrappers,
        vec![expected_default_wrapper]
    );
    assert_eq!(
        extracted_parts.optional_custody_secret_payload,
        Some(expected_secret)
    );
} // port_error_and_fresh_input_error_surface_sources_slot_attributions_and_recovered_inputs

/// Covers: SI-05@v2, PR-04@v2, BRANCH-TEST-SUPPORT-PORT-BUILDERS-AND-PROPTEST-STRATEGIES
/// Contract: every build_* builder and arb_* proptest strategy in filesystem-port/port constructs valid boundary values satisfying all path, payload, fresh-input, resume-input, execution-context, and output-form invariants.
/// Arrange: default invocations across all 21 build_* builders and deterministic seeded TestRunner sampling across all 6 arb_* proptest strategies.
/// Act: invoke all 21 builders and sample 24 deterministic cases from arb_scoped_relative_path, arb_filesystem_target_path, arb_filesystem_write_payload, and plan-aligned fresh/resume/output strategies.
/// Assert: all built instances satisfy production invariants and every generated proptest sample passes slot validation, target-path alignment, and output-form agreement.
#[test]
fn test_support_port_builders_and_proptest_strategies_generate_valid_instances() {
    // Arrange
    let mut runner = TestRunner::new(Config::with_cases(24));
    let rel_strat = arb_scoped_relative_path();
    let target_strat = arb_filesystem_target_path();
    let write_strat = arb_filesystem_write_payload();
    let plan_strat = arb_filesystem_stage_plan_params();

    // Act
    let rel_params = build_scoped_relative_path_params(Default::default());
    let rel = build_scoped_relative_path(Default::default());
    let target_params = build_filesystem_target_path_params(Default::default());
    let target = build_filesystem_target_path(Default::default());
    let write_params = build_filesystem_write_payload_params(Default::default());
    let write = build_filesystem_write_payload(Default::default());
    let slots = build_filesystem_received_slot_descriptors(Default::default());
    let fresh_params = build_filesystem_fresh_input_params(Default::default());
    let fresh = build_filesystem_fresh_input(Default::default());
    let fresh_parts = build_filesystem_fresh_input_parts(Default::default());
    let fresh_err = build_filesystem_fresh_input_error(Default::default());
    let resume_params = build_filesystem_resume_input_params(Default::default());
    let resume = build_filesystem_resume_input(Default::default());
    let call_params = build_filesystem_port_call_params(Default::default());
    let call_payload = build_filesystem_port_call_payload(Default::default());
    let read_params = build_filesystem_read_entry_params(Default::default());
    let read_entry = build_filesystem_read_entry(Default::default());
    let write_out_params = build_filesystem_atomic_write_outcome_params(Default::default());
    let write_out = build_filesystem_atomic_write_outcome(Default::default());
    let out_params = build_filesystem_output_params(Default::default());
    let out = build_filesystem_output(Default::default());

    // Assert
    assert_eq!(rel.as_str(), rel_params.raw_relative_path);
    assert_eq!(target.spec(), &target_params.spec);
    assert_eq!(write.write_form(), write_params.write_form);
    assert!(write.matches_persistence_form());
    assert_eq!(
        slots.principal_permission_form,
        PrincipalPermissionFormDescriptor::FileReadWrite
    );
    assert_eq!(fresh.directive(), &fresh_params.directive);
    assert!(fresh.validate_received_slot_forms().is_ok());
    assert_eq!(fresh_parts.directive, fresh_params.directive);
    assert!(fresh_err.into_recovered_inputs().is_some());
    assert_eq!(resume.directive(), &resume_params.directive);
    assert_eq!(
        call_params.plan_params.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert!(
        call_payload
            .validate_execution_context(FilesystemOperationKind::AtomicTempThenRenameWrite)
            .is_ok()
    );
    assert_eq!(read_entry.byte_length(), read_params.byte_length);
    assert_eq!(
        write_out.committed_byte_length(),
        write_out_params.committed_byte_length
    );
    assert_eq!(out.output_form(), out_params.output_form);

    for _ in 0..24 {
        let sampled_rel = rel_strat
            .new_tree(&mut runner)
            .expect("arb_scoped_relative_path tree")
            .current();
        assert!(sampled_rel.depth() >= 1);

        let sampled_target = target_strat
            .new_tree(&mut runner)
            .expect("arb_filesystem_target_path tree")
            .current();
        assert_eq!(
            sampled_target.path_form_descriptor().holder_scope(),
            sampled_target.holder_scope()
        );

        let sampled_write = write_strat
            .new_tree(&mut runner)
            .expect("arb_filesystem_write_payload tree")
            .current();
        assert!(sampled_write.matches_persistence_form());
        assert!(sampled_write.is_within_declared_max_bytes());

        let sampled_plan = plan_strat
            .new_tree(&mut runner)
            .expect("arb_filesystem_stage_plan_params tree")
            .current();
        let sampled_fresh = arb_filesystem_fresh_input_for_plan(sampled_plan)
            .new_tree(&mut runner)
            .expect("arb_filesystem_fresh_input_for_plan tree")
            .current();
        assert_eq!(
            sampled_fresh.operation_kind(),
            sampled_plan.operation_kind()
        );
        assert_eq!(
            sampled_fresh.validate_received_slot_forms(),
            Ok(sampled_plan.expected_input_forms())
        );

        let sampled_resume = arb_filesystem_resume_input_for_plan(sampled_plan)
            .new_tree(&mut runner)
            .expect("arb_filesystem_resume_input_for_plan tree")
            .current();
        assert_eq!(
            sampled_resume.target_path().path_form_descriptor(),
            sampled_plan.expected_input_forms().target_path_form()
        );

        let sampled_out = arb_filesystem_output_for_plan(sampled_plan)
            .new_tree(&mut runner)
            .expect("arb_filesystem_output_for_plan tree")
            .current();
        assert_eq!(
            sampled_out.detail().operation_kind(),
            sampled_plan.operation_kind()
        );
    }
} // test_support_port_builders_and_proptest_strategies_generate_valid_instances
