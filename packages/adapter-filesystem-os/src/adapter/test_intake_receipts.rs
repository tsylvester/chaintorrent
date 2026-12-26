//! Unit tests covering borrow-only receipt decoding, byte bounds, and cross-slot disagreements on `IFilesystemPort::invoke` for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
};
use filesystem_port::call::FilesystemCallValidationError;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    ContentShardingLayout, FilesystemEffectDeclaration, FilesystemHolderScope,
    FilesystemInputSlotForms, FilesystemInputSlotFormsParams, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemPathFormKind, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    ContentAddressedArtifactKind, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemPortCallParams, FilesystemPortCallPayload, FilesystemSingleUseToken,
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams, IFilesystemPort,
    ScopedRelativePath, ScopedRelativePathParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, DeploymentIdentityError, EvmBytes20PrincipalView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
    arb_malformed_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleObjectRole, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::OsFilesystemFailureDetail;

use super::OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER;
use super::telemetry_and_errors::{
    StageContextBuildParams, build_stage_error_context, make_member_value_refusal,
    package_stage_recovered_inputs,
};
use super::test::{
    ExpectedOsErrorParams, TempTestDir, assert_whole_os_pre_custody_error, make_adapter_in,
    make_named_path, make_resumable_finality, make_stage_key, run_current_thread,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-RECEIPT-DECODE-BOUND-OR-CROSS-SLOT-REFUSED@v2
/// Contract: invoke refuses malformed product receipts, exceeded write payload bounds, and cross-slot Merkle/SingleUseDeploymentId disagreements synchronously while recovering unconsumed wrappers and emitting setting-named events.
/// Arrange: PlaintextCasStore adapter with mismatched MerkleRootProduct vs target path, JobAndIdempotencyStore adapter with disagreeing SingleUseDeploymentId vs IdentityPartitioned DeploymentId and malformed PrincipalId, and ConfigurationStore adapter with write payload exceeding write_form.max_payload_bytes.
/// Act: invoke each case under armed telemetry_capture::capture::arm on a current-thread Tokio runtime.
/// Assert: each returns ValueRefusal with the expected downcast error, recovers any unconsumed single-use wrapper, and emits "write_form.max_payload_bytes".
#[test]
fn invoke_refuses_receipt_decode_bounds_and_cross_slot_disagreements() {
    // Arrange
    let temp = TempTestDir::new("intake-receipts");
    let cas_adapter = make_adapter_in(
        temp.child("cas"),
        FilesystemHolderScope::PlaintextCasStore,
        4_096,
        5_000,
    );
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cas_path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let root_a = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x11_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("root_a valid");
    let root_b = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x22_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("root_b valid");
    let product_b = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: merkle_form,
        view: MerkleRootView::PlaintextPublic { root: root_b },
    })
    .expect("product_b valid");
    let cas_target_a = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: root_a,
        },
    })
    .expect("cas_target_a valid");
    let cas_read_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: cas_path_form,
                    principal_permission_form:
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: Some(merkle_form),
                },
            )
            .expect("cas slots valid"),
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 1_024,
            call_deadline_millis: 2_000,
        })
        .expect("cas read plan valid");

    let cfg_adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        64,
        5_000,
    );
    let cfg_write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 64,
    })
    .expect("cfg write form valid");
    let cfg_path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let cfg_write_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: cfg_path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: Some(cfg_write_form),
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("cfg write slots valid"),
            effect_declaration: FilesystemEffectDeclaration::Irreversible(
                make_resumable_finality(),
            ),
            admits_crash_repetition: true,
            max_io_bytes: 64,
            call_deadline_millis: 2_000,
        })
        .expect("cfg write plan valid");
    let oversized_wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form: cfg_write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(vec![0xAA_u8; 65]),
    })
    .expect("write payload wrapper admits <= 256MiB");

    let job_adapter = make_adapter_in(
        temp.child("job"),
        FilesystemHolderScope::JobAndIdempotencyStore,
        4_096,
        5_000,
    );
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7_u8; 32]),
    );
    let bad_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed principal")
        .current();
    let expected_bad_p_inner = bad_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect_err("malformed principal receipt decode must fail");
    let dep_a = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("dep_a valid");
    let su_dep_b = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0x32_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("su_dep_b valid");
    let valid_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x55_u8; 20],
        }),
    })
    .expect("valid principal");
    let job_id_path_form = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        optional_deployment_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        max_relative_depth: 16,
    };
    let su_dep_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let job_read_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: job_id_path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: None,
                    single_use_input_form: Some(su_dep_form),
                    merkle_root_form: None,
                },
            )
            .expect("job slots valid"),
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 1_024,
            call_deadline_millis: 2_000,
        })
        .expect("job read plan valid");
    let rel_run = ScopedRelativePath::try_new(ScopedRelativePathParams {
        raw_relative_path: "state/run.bin".to_owned(),
    })
    .expect("rel valid");
    let job_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            principal_id: valid_principal,
            optional_deployment_id: Some(dep_a.clone()),
            max_relative_depth: 16,
            relative_path: rel_run.clone(),
        },
    })
    .expect("job target valid");
    let bad_principal_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            principal_id: bad_principal,
            optional_deployment_id: Some(dep_a),
            max_relative_depth: 16,
            relative_path: rel_run,
        },
    })
    .expect("bad principal target preserves form");

    let oversized_target =
        make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "too-big.bin");

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![String::from("adapter_filesystem_os")],
        max_records: 128,
    });
    let (merkle_err, bound_err, dep_err, bad_p_err) = run_current_thread(async {
        let e1 = cas_adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: cas_read_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 20),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                                optional_expected_secret_form: None,
                            },
                            target_path: cas_target_a.clone(),
                            principal_permission:
                                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: Some(product_b),
                        })
                        .expect("cas fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("merkle root mismatch must fail");
        let e2 = cfg_adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: cfg_write_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 21),
                    optional_fencing_token: Some(FencingToken::initial()),
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::AtomicWrite,
                            target_path: oversized_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: Some(oversized_wp),
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("oversized fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("oversized payload must fail");
        let e3 = job_adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: job_read_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 22),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                                optional_expected_secret_form: None,
                            },
                            target_path: job_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: None,
                            optional_single_use_token: Some(
                                FilesystemSingleUseToken::DeploymentAllocation(su_dep_b),
                            ),
                            optional_merkle_root: None,
                        })
                        .expect("dep disagreement fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("single-use deployment disagreement must fail");
        let su_dep_c = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView {
                bytes: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
            },
        })
        .expect("su_dep_c valid");
        let e4 = job_adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: job_read_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 23),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                                optional_expected_secret_form: None,
                            },
                            target_path: bad_principal_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: None,
                            optional_single_use_token: Some(
                                FilesystemSingleUseToken::DeploymentAllocation(su_dep_c),
                            ),
                            optional_merkle_root: None,
                        })
                        .expect("bad principal fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("malformed principal must fail");
        (e1, e2, e3, e4)
    });
    let captured = guard.finish();

    // Assert
    assert_whole_os_pre_custody_error(
        &merkle_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::MerkleCommitmentMismatch {
                path_form_kind: FilesystemPathFormKind::ContentAddressedMerkle,
            },
            optional_target_path: Some(&cas_target_a),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                20,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &bound_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes: 65,
                max_io_bytes: 64,
            },
            optional_target_path: Some(&oversized_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                21,
            )),
            optional_fencing_token: Some(FencingToken::initial()),
            optional_recovered_inputs: None,
        },
    );
    let expected_su_dep_b = || {
        SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView {
                bytes: [0x32_u8; BYTES64_IDENTIFIER_BYTES],
            },
        })
        .expect("expected su_dep_b valid")
    };
    let expected_dep_outer = *make_member_value_refusal(
        build_stage_error_context(StageContextBuildParams {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
            optional_target_path: Some(&job_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                22,
            )),
            optional_fencing_token: None,
        }),
        Box::new(FilesystemCallValidationError::SingleUseDeploymentValueDisagreement),
        package_stage_recovered_inputs(
            Some(FilesystemSingleUseToken::DeploymentAllocation(
                expected_su_dep_b(),
            )),
            None,
        ),
    );
    assert_eq!(dep_err, expected_dep_outer);
    assert_eq!(
        dep_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&FilesystemCallValidationError::SingleUseDeploymentValueDisagreement)
    );
    assert_eq!(
        dep_err
            .into_recovered_inputs()
            .expect("single-use deployment id recovered")
            .into_parts()
            .single_use_deployment_ids,
        vec![expected_su_dep_b()]
    );

    let expected_su_dep_c = || {
        SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView {
                bytes: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
            },
        })
        .expect("expected su_dep_c valid")
    };
    let expected_bad_p_outer = *make_member_value_refusal(
        build_stage_error_context(StageContextBuildParams {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
            optional_target_path: Some(&bad_principal_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                23,
            )),
            optional_fencing_token: None,
        }),
        Box::new(expected_bad_p_inner.clone()),
        package_stage_recovered_inputs(
            Some(FilesystemSingleUseToken::DeploymentAllocation(
                expected_su_dep_c(),
            )),
            None,
        ),
    );
    assert_eq!(bad_p_err, expected_bad_p_outer);
    assert_eq!(
        bad_p_err.downcast_member_source_ref::<DeploymentIdentityError>(),
        Some(&expected_bad_p_inner)
    );
    assert_eq!(
        bad_p_err
            .into_recovered_inputs()
            .expect("single-use deployment id recovered on malformed principal")
            .into_parts()
            .single_use_deployment_ids,
        vec![expected_su_dep_c()]
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("write_form.max_payload_bytes"))
    );
} // invoke_refuses_receipt_decode_bounds_and_cross_slot_disagreements
