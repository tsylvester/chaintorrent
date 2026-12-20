//! Port-contract check 5 (`CiphertextSingleTierShardingAndSchemeIsolation`) for [`super::run_filesystem_port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleObjectRole, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    ContentShardingLayout, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use crate::port::{
    ContentAddressedArtifactKind, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallPayload, FilesystemReadContent,
    FilesystemReadOutcome, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams,
};

use super::contract_helpers::{
    call_subject_ok, contract_fencing_token, contract_resumable_finality, contract_stage_key,
    prepare_checked_subject,
};
use super::interface::{
    FilesystemPortContractCheck, FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams, FilesystemPortContractViolation,
};
use super::interface_contract::{
    CiphertextSchemePlans, InternalContractCheckReturn, InternalContractSetupReturn,
};

pub(super) async fn check_ciphertext_single_tier_and_scheme_isolation(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::CiphertextSingleTierShardingAndSchemeIsolation;
    let resumable = contract_resumable_finality()?;
    let ct_merkle_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_merkle_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let ct_path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::CiphertextStore,
        object_role: MerkleObjectRole::Ciphertext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::SinglePrefixTier,
    };
    let bao_path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::CiphertextStore,
        object_role: MerkleObjectRole::Ciphertext,
        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        sharding_layout: ContentShardingLayout::SinglePrefixTier,
    };
    let ct_write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::CiphertextStore,
        target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: Some(ct_merkle_form),
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 2_048,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let bao_write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::CiphertextStore,
        target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: Some(bao_merkle_form),
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 2_048,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: params.identifier,
        holder_scope: FilesystemHolderScope::CiphertextStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ]),
        admitted_path_forms: BTreeSet::from([ct_path_form, bao_path_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([ct_write_form, bao_write_form]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([resumable]),
        max_supported_io_bytes: 4_096,
        max_supported_deadline_millis: 10_000,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let make_plans = |pf, wf, mf| -> InternalContractSetupReturn<CiphertextSchemePlans> {
        let wp = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::CiphertextStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: pf,
                    principal_permission_form:
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    atomic_write_form: Some(wf),
                    single_use_input_form: None,
                    merkle_root_form: Some(mf),
                },
            )
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                }
            })?,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 2_048,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            }
        })?;
        let rp = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::CiphertextStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: pf,
                    principal_permission_form:
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: Some(mf),
                },
            )
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                }
            })?,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 2_048,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            }
        })?;
        Ok(CiphertextSchemePlans {
            write_plan: wp,
            read_plan: rp,
        })
    };

    let ct_plans = make_plans(ct_path_form, ct_write_form, ct_merkle_form)?;
    let bao_plans = make_plans(bao_path_form, bao_write_form, bao_merkle_form)?;
    let subject = prepare_checked_subject(deps, params, check, decl, 5_001).await?;

    let ct_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0xCD_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    bao_bytes[..32].fill(0xCD_u8);
    let bao_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        bytes: bao_bytes,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let ct_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: ct_merkle_form,
        view: MerkleRootView::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            root: ct_root,
        },
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let bao_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: bao_merkle_form,
        view: MerkleRootView::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            root: bao_root,
        },
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let ct_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::CiphertextStore,
            object_role: MerkleObjectRole::Ciphertext,
            sharding_layout: ContentShardingLayout::SinglePrefixTier,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: ct_root,
        },
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let bao_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::CiphertextStore,
            object_role: MerkleObjectRole::Ciphertext,
            sharding_layout: ContentShardingLayout::SinglePrefixTier,
            artifact_kind: ContentAddressedArtifactKind::MerkleOutboard,
            merkle_root: bao_root,
        },
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        51,
        params.initial_unix_millis,
    )?;

    let ct_wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form: ct_write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(b"ct-ciphertext-blob".to_vec()),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let bao_wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form: bao_write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(b"bao-outboard-blob".to_vec()),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;

    let _ = call_subject_ok(
        &subject,
        params.identifier,
        check,
        ct_plans.write_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: Some(contract_fencing_token(1)?),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::AtomicWrite,
                    target_path: ct_target.clone(),
                    principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    optional_write_payload: Some(ct_wp),
                    optional_single_use_token: None,
                    optional_merkle_root: Some(ct_product.clone()),
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                    }
                })?,
            ),
        },
    )
    .await?;
    let _ = call_subject_ok(
        &subject,
        params.identifier,
        check,
        bao_plans.write_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: Some(contract_fencing_token(2)?),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::AtomicWrite,
                    target_path: bao_target.clone(),
                    principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    optional_write_payload: Some(bao_wp),
                    optional_single_use_token: None,
                    optional_merkle_root: Some(bao_product.clone()),
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                    }
                })?,
            ),
        },
    )
    .await?;

    let ct_read = call_subject_ok(
        &subject,
        params.identifier,
        check,
        ct_plans.read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    },
                    target_path: ct_target,
                    principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    optional_write_payload: None,
                    optional_single_use_token: None,
                    optional_merkle_root: Some(ct_product),
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                    }
                })?,
            ),
        },
    )
    .await?;
    let bao_read = call_subject_ok(
        &subject,
        params.identifier,
        check,
        bao_plans.read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    },
                    target_path: bao_target,
                    principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    optional_write_payload: None,
                    optional_single_use_token: None,
                    optional_merkle_root: Some(bao_product),
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                    }
                })?,
            ),
        },
    )
    .await?;

    let ct_matches = matches!(
        ct_read.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.content() == &FilesystemReadContent::PublicOrAtRestCiphertext(b"ct-ciphertext-blob".to_vec())
    );
    let bao_matches = matches!(
        bao_read.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.content() == &FilesystemReadContent::PublicOrAtRestCiphertext(b"bao-outboard-blob".to_vec())
    );
    if !ct_matches || !bao_matches {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        );
    }

    Ok(4_u32)
}
