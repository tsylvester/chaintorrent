//! Port-contract check 4 (`PlaintextCasMerkleCommitAndImmutableSeal`) for [`super::run_filesystem_port_contract`].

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
    ContentAddressedArtifactKind, FilesystemAtomicWriteSettlement, FilesystemFreshInput,
    FilesystemFreshInputParams, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemMissingEntryPolicy, FilesystemOperationOutput, FilesystemPortCallPayload,
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams,
};

use super::contract_helpers::{
    call_subject_expect_value_refusal, call_subject_ok, contract_fencing_token,
    contract_resumable_finality, contract_stage_key, prepare_checked_subject,
};
use super::interface::{
    CorruptContractTargetParams, CorruptContractTargetPayload, FilesystemContractCorruptionKind,
    FilesystemPortContractCheck, FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams, FilesystemPortContractViolation,
};
use super::interface_contract::{InternalContractCheckReturn, InternalContractSetupReturn};

pub(super) async fn check_plaintext_cas_merkle_and_immutable_seal(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::PlaintextCasMerkleCommitAndImmutableSeal;
    let resumable = contract_resumable_finality()?;
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: Some(merkle_form),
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
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ]),
        admitted_path_forms: BTreeSet::from([path_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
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
    let write_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form:
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    atomic_write_form: Some(write_form),
                    single_use_input_form: None,
                    merkle_root_form: Some(merkle_form),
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
    let read_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form:
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: Some(merkle_form),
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

    let subject = prepare_checked_subject(deps, params, check, decl, 4_001).await?;
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0xAB_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: merkle_form,
        view: MerkleRootView::PlaintextPublic { root },
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: root,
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
        41,
        params.initial_unix_millis,
    )?;

    let make_write_payload = |bytes: &[u8],
                              seq: u64|
     -> InternalContractSetupReturn<FilesystemPortCallPayload> {
        let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
            write_form,
            content: FilesystemWriteContent::PublicOrAtRestCiphertext(bytes.to_vec()),
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            }
        })?;
        Ok(FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: Some(contract_fencing_token(seq)?),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::AtomicWrite,
                    target_path: target.clone(),
                    principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    optional_write_payload: Some(wp),
                    optional_single_use_token: None,
                    optional_merkle_root: Some(product.clone()),
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                    }
                })?,
            ),
        })
    };

    let first_out = call_subject_ok(
        &subject,
        params.identifier,
        check,
        write_plan,
        make_write_payload(b"plaintext-cas-block-v1", 1)?,
    )
    .await?;
    let idempotent_out = call_subject_ok(
        &subject,
        params.identifier,
        check,
        write_plan,
        make_write_payload(b"plaintext-cas-block-v1", 2)?,
    )
    .await?;
    let first_ok = matches!(
        first_out.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(o)
            if o.settlement_kind() == FilesystemAtomicWriteSettlement::StagedAndRenamed
    );
    let second_ok = matches!(
        idempotent_out.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(o)
            if o.settlement_kind() == FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
    );
    if !first_ok || !second_ok {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            },
        );
    }

    // Divergent write against ImmutableReadOnlyFile CreateOrIdempotentMatch target must fail with ValueRefusal.
    let _ = call_subject_expect_value_refusal(
        &subject,
        params.identifier,
        check,
        write_plan,
        make_write_payload(b"tampered-cas-overwrite", 3)?,
    )
    .await?;

    // Backing-store byte truncation must fail closed on ReadCommittedEntry (`PR-04`).
    let _ = subject
        .fixture_controller
        .corrupt_target_or_permission(
            CorruptContractTargetParams {
                corruption_kind: FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
                target_byte_length: 4,
            },
            CorruptContractTargetPayload {
                target_path: target.clone(),
            },
        )
        .await
        .map_err(|source| FilesystemPortContractViolation::FixtureControl {
            check,
            source: Box::new(source),
        })?;
    let _ = call_subject_expect_value_refusal(
        &subject,
        params.identifier,
        check,
        read_plan,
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
                    target_path: target,
                    principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    optional_write_payload: None,
                    optional_single_use_token: None,
                    optional_merkle_root: Some(product),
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

    Ok(4_u32)
}
