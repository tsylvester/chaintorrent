//! Unit tests for [`super::call_filesystem`] port error propagation, post-invoke output conformance auditing, successful `Fresh` and `ResumeByKey` dispatch, and [`super::FilesystemCallValidationError`] `Display` and `Error::source` branches.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{build_fencing_token, build_stage_idempotency_key};
use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleCommitmentError, MerkleObjectRole, MerkleRootConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, arb_malformed_merkle_root_product,
    build_decode_merkle_root_params, build_merkle_root, build_merkle_root_product,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor,
    FilesystemStagePlanParamsOverrides, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_finality_declaration, build_filesystem_input_slot_forms,
    build_filesystem_output_form_descriptor, build_filesystem_stage_plan_params,
    build_staging_temp_key_descriptor,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemStageErrorContextOverrides, SyntheticFilesystemMemberError, build_filesystem_error,
    build_filesystem_stage_error_context, build_synthetic_filesystem_member_error,
};
use crate::port::{
    ContentAddressedArtifactKind, FilesystemEntryKind, FilesystemFreshInputOverrides,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemOutputOverrides, FilesystemPortCallPayloadOverrides,
    FilesystemReadContent, FilesystemReadEntryOverrides, FilesystemReadOutcome,
    FilesystemResumeInputOverrides, FilesystemResumeOperationDirective,
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, FilesystemWritePayloadOverrides,
    SharedFilesystemPortRef, build_filesystem_fresh_input, build_filesystem_output,
    build_filesystem_port_call_payload, build_filesystem_read_entry, build_filesystem_resume_input,
    build_filesystem_target_path, build_filesystem_write_payload,
};

use super::test::poll_ready;
use super::{
    FilesystemCallParamsOverrides, FilesystemCallValidationError, MockFilesystemPortMode,
    MockFilesystemPortOverrides, build_call_filesystem_deps, build_filesystem_call_params,
    build_mock_filesystem_port, call_filesystem,
};

/// Covers: SI-05@v3, BRANCH-CALL-PORT-INVOKE-ERROR-PROPAGATED@v2
/// Contract: when all pre-dispatch checks succeed and IFilesystemPort::invoke resolves to Err(port_error), call_filesystem propagates port_error unchanged with its disposition, stage context, and opaque MemberSource intact.
/// Arrange: MockFilesystemPort in PropagateSyntheticMemberFailure mode under AmbiguousInFlightFailure disposition, matching declaration, and valid Fresh write payload.
/// Act: invoke call_filesystem against the failing MockFilesystemPort.
/// Assert: returns Err(FilesystemError) with AmbiguousInFlightFailure disposition, reference-downcast SyntheticFilesystemMemberError matching the default synthetic error, and None recovered inputs.
#[test]
fn call_filesystem_propagates_port_invoke_error_unchanged() {
    // Arrange
    let declaration = build_filesystem_declaration(Default::default());
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::PropagateSyntheticMemberFailure),
        synthetic_disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let params = build_filesystem_call_params(Default::default());
    let payload = build_filesystem_port_call_payload(Default::default());
    let expected_member = build_synthetic_filesystem_member_error(Default::default());
    let expected_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_member.clone(),
        ))),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(call_filesystem(&deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("port invocation failure must propagate");
    assert_eq!(actual_error, expected_outer);
    assert_eq!(
        actual_error.downcast_member_source_ref::<SyntheticFilesystemMemberError>(),
        Some(&expected_member)
    );
    assert!(actual_error.into_recovered_inputs().is_none());
} // call_filesystem_propagates_port_invoke_error_unchanged

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CALL-POST-INVOKE-OUTPUT-CONFORMANCE-FAILURE
/// Contract: when IFilesystemPort::invoke returns Ok(output) whose output_form disagrees with expected_output_form or whose emitted MerkleRootProduct fails decode_receipt or disagrees with a ContentAddressedMerkle target root, call_filesystem fails closed with ValueRefusal on ReadCommittedEntry and SettledPostEffectFailure on mutating operations.
/// Arrange: (1) mutating MockFilesystemPort in EmitMismatchedOutputForm mode, and (2) PlaintextCasStore ReadCommittedEntry MockFilesystemPort returning an emitted malformed MerkleRootProduct via output_override.
/// Act: invoke call_filesystem on the mutating mismatched-output port and on the read-only malformed-Merkle-output port.
/// Assert: mutating call returns SettledPostEffectFailure with EmittedOutputFormDisagreement and None recovery, and read-only call returns ValueRefusal with FilesystemCallValidationError::MerkleCommitment and None recovery.
#[test]
fn call_filesystem_audits_post_invoke_output_conformance_with_operation_disposition() {
    // Arrange
    let declaration = build_filesystem_declaration(Default::default());
    let mismatch_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::EmitMismatchedOutputForm),
        ..Default::default()
    });
    let mismatch_ref: SharedFilesystemPortRef<'_> = &mismatch_port;
    let mismatch_deps = build_call_filesystem_deps(&declaration, mismatch_ref, Default::default());
    let mutating_params = build_filesystem_call_params(Default::default());
    let mutating_payload = build_filesystem_port_call_payload(Default::default());
    let expected_mutating_member = FilesystemCallValidationError::EmittedOutputFormDisagreement {
        expected: FilesystemOutputFormDescriptor::from_admitted_stage(&mutating_params.plan_params),
        actual: FilesystemOutputFormDescriptor::from_admitted_stage(
            &build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
                ..Default::default()
            }),
        ),
    };
    let expected_mutating_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::SettledPostEffectFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_mutating_member.clone(),
        ))),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });

    let mut runner = TestRunner::new(Config::with_cases(4));
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let malformed_merkle = arb_malformed_merkle_root_product(merkle_form)
        .new_tree(&mut runner)
        .expect("malformed MerkleRootProduct tree")
        .current();
    let expected_read_member = FilesystemCallValidationError::MerkleCommitment(
        malformed_merkle
            .decode_receipt(build_decode_merkle_root_params(
                DecodeMerkleRootParamsOverrides {
                    accepted_form: Some(merkle_form),
                },
            ))
            .expect_err("malformed MerkleRootProduct must fail decode_receipt"),
    );
    let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let read_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(Some(merkle_form)),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        }),
        ..Default::default()
    });
    let cas_declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
        ])),
        admitted_path_forms: Some(BTreeSet::from([path_form])),
        admitted_atomic_write_forms: Some(BTreeSet::new()),
        admitted_finality_declarations: Some(BTreeSet::new()),
        ..Default::default()
    });
    let path_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x52_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let valid_input_merkle =
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(merkle_form),
            view: Some(MerkleRootView::PlaintextPublic { root: path_root }),
        });
    let target_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: path_root,
        }),
    });
    let read_output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&read_plan);
    let non_conformant_read_output = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(read_output_form),
        target_path: Some(target_path.clone()),
        applied_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        detail: Some(FilesystemOperationOutput::ReadEntry(
            FilesystemReadOutcome::Present(build_filesystem_read_entry(
                FilesystemReadEntryOverrides {
                    entry_kind: Some(FilesystemEntryKind::RegularFile),
                    observed_permission: Some(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                    byte_length: Some(4),
                    content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(vec![
                        1, 2, 3, 4,
                    ])),
                    optional_verified_merkle_root: Some(Some(malformed_merkle)),
                },
            )),
        )),
    });
    let bad_read_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(cas_declaration.clone()),
        output_override: Some(non_conformant_read_output),
        ..Default::default()
    });
    let bad_read_ref: SharedFilesystemPortRef<'_> = &bad_read_port;
    let bad_read_deps =
        build_call_filesystem_deps(&cas_declaration, bad_read_ref, Default::default());
    let read_params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(read_plan),
        ..Default::default()
    });
    let read_key = build_stage_idempotency_key(Default::default());
    let read_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(read_key),
        optional_fencing_token: Some(None),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                    missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                    optional_expected_secret_form: None,
                }),
                target_path: Some(target_path),
                principal_permission: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                optional_write_payload: Some(None),
                optional_merkle_root: Some(Some(valid_input_merkle)),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let expected_read_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
                operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                optional_idempotency_key: Some(Some(read_key)),
                optional_fencing_token: Some(None),
                optional_merkle_root: Some(Some(path_root)),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_read_member.clone(),
        ))),
        optional_recovered_inputs: Some(None),
    });

    // Act
    let mutating_outcome = poll_ready(call_filesystem(
        &mismatch_deps,
        mutating_params,
        mutating_payload,
    ));
    let read_outcome = poll_ready(call_filesystem(&bad_read_deps, read_params, read_payload));

    // Assert
    let mutating_err = mutating_outcome.expect_err("mismatched emitted output_form must fail");
    assert_eq!(mutating_err, expected_mutating_outer);
    assert_eq!(
        mutating_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&expected_mutating_member)
    );
    assert!(mutating_err.into_recovered_inputs().is_none());

    let read_err = read_outcome.expect_err("malformed emitted MerkleRootProduct must fail");
    assert_eq!(read_err, expected_read_outer);
    assert_eq!(
        read_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&expected_read_member)
    );
    assert!(read_err.into_recovered_inputs().is_none());
} // call_filesystem_audits_post_invoke_output_conformance_with_operation_disposition

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CALL-DISPATCH-AND-COMMIT-SUCCESS@v2
/// Contract: when member selection, execution context, accept_filesystem_stage, pre-effect receipt decoders, cross-slot root checks, port invocation, and post-call output conformance succeed across Fresh and ResumeByKey envelopes, call_filesystem returns Ok(FilesystemOutput) directly.
/// Arrange: PlaintextCasStore CtMerkle512_4kV1 ContentAddressedMerkle CreateOrIdempotentMatch write stage plan, conformant MockFilesystemPort, and aligned Fresh and ResumeByKey payloads.
/// Act: invoke call_filesystem on the Fresh payload and on the ResumeByKey payload across the same local CallFilesystemDeps borrow.
/// Assert: both invocations return Ok(FilesystemOutput) matching expected_output_form, target_path, and verified MerkleRootProduct.
#[test]
fn call_filesystem_dispatches_fresh_and_resume_by_key_envelopes_to_conformant_success() {
    // Arrange
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        required_merkle_root_form: Some(Some(merkle_form)),
        ..Default::default()
    });
    let finality = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        crash_repetition_policy: Some(FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence),
        ..Default::default()
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(None),
                merkle_root_form: Some(Some(merkle_form)),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(finality)),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_path_forms: Some(BTreeSet::from([path_form])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_finality_declarations: Some(BTreeSet::from([finality])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xAB_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let merkle_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(merkle_form),
        view: Some(MerkleRootView::PlaintextPublic { root }),
    });
    let expected_merkle_product = merkle_product.clone();
    let target_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: root,
        }),
    });
    let fresh_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(Default::default())),
        optional_fencing_token: Some(Some(build_fencing_token(Default::default()))),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                target_path: Some(target_path.clone()),
                principal_permission: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        ..Default::default()
                    },
                ))),
                optional_merkle_root: Some(Some(merkle_product.clone())),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let resume_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(Default::default())),
        optional_fencing_token: Some(Some(build_fencing_token(Default::default()))),
        envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
            build_filesystem_resume_input(FilesystemResumeInputOverrides {
                directive: Some(FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key: build_staging_temp_key_descriptor(Default::default()),
                    replacement_policy: write_form.replacement_policy(),
                    settled_output_custody: write_form.settled_output_custody(),
                    optional_expected_byte_length: Some(35),
                }),
                target_path: Some(target_path.clone()),
                principal_permission: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                optional_merkle_root: Some(Some(merkle_product)),
            }),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_form = FilesystemOutputFormDescriptor::from_admitted_stage(&plan_params);

    // Act
    let fresh_output = poll_ready(call_filesystem(&deps, params, fresh_payload))
        .expect("conformant Fresh CAS write must succeed");
    let resume_output = poll_ready(call_filesystem(&deps, params, resume_payload))
        .expect("conformant ResumeByKey CAS write must succeed");

    // Assert
    assert_eq!(fresh_output.output_form(), expected_form);
    assert_eq!(fresh_output.target_path(), &target_path);
    assert!(matches!(
        fresh_output.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(write_out)
            if write_out.optional_verified_merkle_root() == Some(&expected_merkle_product)
    ));
    assert_eq!(resume_output.output_form(), expected_form);
    assert_eq!(resume_output.target_path(), &target_path);
    assert!(matches!(
        resume_output.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(write_out)
            if write_out.optional_verified_merkle_root() == Some(&expected_merkle_product)
    ));
} // call_filesystem_dispatches_fresh_and_resume_by_key_envelopes_to_conformant_success

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CALL-VALIDATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-CALL-VALIDATION-ERROR-SOURCE-DELEGATE, BRANCH-CALL-VALIDATION-ERROR-SOURCE-NONE
/// Contract: FilesystemCallValidationError formats secret-free Display diagnostics across all eight variants, surfaces carried MerkleCommitmentError and SecretWrapperError references via Error::source, and returns None on all six local variants.
/// Arrange: table of all eight FilesystemCallValidationError variants including MerkleCommitment(EmptyCanonicalEncoding) and SecretWrapper(MemoryOnlySecretPersistenceRefused).
/// Act: format each variant via Display and query Error::source on each variant.
/// Assert: every formatted message is non-empty and secret-free, MerkleCommitment and SecretWrapper delegate Error::source to their inner errors, and all six local variants return None.
#[test]
fn filesystem_call_validation_error_formats_secret_free_diagnostics_and_delegates_sources() {
    // Arrange
    let out_form_a = build_filesystem_output_form_descriptor(Default::default());
    let alt_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        ..Default::default()
    });
    let out_form_b = FilesystemOutputFormDescriptor::from_admitted_stage(&alt_plan);
    let inner_merkle = MerkleCommitmentError::EmptyCanonicalEncoding;
    let inner_secret = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::PieceGroupKey,
    };
    let local_cases = [
        (
            "read_only_resume",
            FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume {
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
            "read_committed_entry",
        ),
        (
            "write_ceiling",
            FilesystemCallValidationError::WritePayloadBytesExceedStageCeiling {
                actual_bytes: 129,
                declared_write_max_bytes: 128,
                stage_max_io_bytes: 128,
            },
            "129",
        ),
        (
            "resume_ceiling",
            FilesystemCallValidationError::ResumeExpectedBytesExceedStageCeiling {
                expected_bytes: 257,
                declared_write_max_bytes: 256,
                stage_max_io_bytes: 256,
            },
            "257",
        ),
        (
            "deployment_disagreement",
            FilesystemCallValidationError::SingleUseDeploymentValueDisagreement,
            "deployment",
        ),
        (
            "merkle_disagreement",
            FilesystemCallValidationError::ContentAddressedMerkleRootDisagreement,
            "Merkle",
        ),
        (
            "output_form_disagreement",
            FilesystemCallValidationError::EmittedOutputFormDisagreement {
                expected: out_form_a,
                actual: out_form_b,
            },
            "atomic_temp_then_rename_write",
        ),
    ];
    let merkle_variant = FilesystemCallValidationError::MerkleCommitment(inner_merkle.clone());
    let secret_variant = FilesystemCallValidationError::SecretWrapper(inner_secret);

    // Act
    let merkle_text = merkle_variant.to_string();
    let secret_text = secret_variant.to_string();

    // Assert
    for (case_name, variant, expected_substring) in &local_cases {
        let rendered = variant.to_string();
        assert!(
            rendered.contains(expected_substring),
            "case {case_name}: expected {rendered:?} to contain {expected_substring:?}"
        );
        assert!(
            variant.source().is_none(),
            "case {case_name}: local variant must report None source"
        );
    }
    assert!(!merkle_text.is_empty());
    assert_eq!(
        merkle_variant
            .source()
            .and_then(|src| src.downcast_ref::<MerkleCommitmentError>()),
        Some(&inner_merkle)
    );
    assert!(secret_text.contains("piece_group_key"));
    assert_eq!(
        secret_variant
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>()),
        Some(&inner_secret)
    );
} // filesystem_call_validation_error_formats_secret_free_diagnostics_and_delegates_sources
