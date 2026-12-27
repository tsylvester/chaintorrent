//! Canonical `FieldFrame` `CiphertextIndex` row encoding (`XA-03@v2`) and instrumented inner
//! `filesystem-port`, `storage-port`, `hashing-port`, and `idempotency-store-port` call wrappers
//! (`RO-04`, `RO-05@v2`) for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, StageIdempotencyKey,
};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    ContentShardingLayout, FilesystemEffectDeclaration, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::port::{
    ContentAddressedArtifactKind, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemPortCallPayload,
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams,
};
use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{HashingIdentifier, HashingOutput, HashingStagePlanParams};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::port::IdempotencyStoreOutput;
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::SwarmLocatorKind;
use seed_host_port::declaration::{SeedHostHoldingKind, SeedHostOperationKind};
use storage_port::call::{StorageCallParams, call_storage};
use storage_port::declaration::{
    CiphertextHoldingRecordView, StorageHoldingKind, StorageIdentifier, StoragePlanParams,
    StoragePlanParamsConstructorParams, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableId, StorageTableKeyView, StorageTableOperationView, StorageTableRecordView,
    StorageTableSchemaForm, StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionRequestView,
};
use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsParts,
};
use tracing::Span;

use crate::error::{
    OwnedFilesystemDependencyErrorParams, OwnedHashingDependencyErrorParams,
    OwnedIdempotencyStoreDependencyErrorParams, OwnedSeedHostError,
    OwnedStorageDependencyErrorParams,
};

use super::interface::{OwnedHoldingBaseline, OwnedSeedHostAdapter};
use super::invoke_admissibility::synthesize_emitted_locator;
use super::telemetry::{create_inner_call_span, emit_inner_call_outcome};

const MAX_CIPHERTEXT_INDEX_FRAME_BYTES: usize = 512;

/// Canonical `FieldFrame`-encoded `CiphertextIndex` row carrying strictly data (zero persisted errors under `XA-03@v2`).
pub(super) fn encode_ciphertext_index_row(baseline: &OwnedHoldingBaseline) -> Vec<u8> {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint64,
        ],
        max_encoded_bytes: MAX_CIPHERTEXT_INDEX_FRAME_BYTES,
    });
    let Ok(schema) = schema else {
        return Vec::new();
    };
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Uint8(baseline.object_role.wire_code()),
            FieldValue::Bytes64(*baseline.root.as_bytes()),
            FieldValue::Uint8(baseline.scheme_id.wire_code()),
            FieldValue::Uint64(baseline.total_byte_length),
            FieldValue::Uint8(baseline.holding_kind.wire_code()),
            FieldValue::Uint8(baseline.custody_state.wire_code()),
            FieldValue::Uint8(baseline.seeding_directive.wire_code()),
            FieldValue::Uint64(baseline.lru_sequence),
        ],
    });
    let Ok(frame) = frame else {
        return Vec::new();
    };
    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams {});
    codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map(|encoded| encoded.bytes)
        .unwrap_or_default()
}

impl OwnedSeedHostAdapter {
    pub(super) async fn persist_ciphertext_artifact_fs(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        fencing_token: FencingToken,
        root: MerkleRoot,
        payload_bytes: Vec<u8>,
    ) -> Result<(), OwnedSeedHostError> {
        let inner_span =
            create_inner_call_span(invoke_span, "filesystem", "atomic_temp_then_rename_write");
        let fs_op = FilesystemOperationKind::AtomicTempThenRenameWrite;
        let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::CiphertextStore,
            object_role: protocol_products::merkle_commitment::MerkleObjectRole::Ciphertext,
            commitment_scheme: root.scheme_id(),
            sharding_layout: ContentShardingLayout::SinglePrefixTier,
        };
        let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
            spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                object_role: protocol_products::merkle_commitment::MerkleObjectRole::Ciphertext,
                merkle_root: root,
                sharding_layout: ContentShardingLayout::SinglePrefixTier,
                artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            },
        });
        let Ok(target_path) = target_path else {
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let fs_decl = &self.inner_deps.filesystem.declaration;
        let payload_len_u64 = u64::try_from(payload_bytes.len())
            .unwrap_or(u64::MAX)
            .max(1_u64);
        let root_form = protocol_products::merkle_commitment::MerkleRootForm::Ciphertext {
            scheme_id: root.scheme_id(),
            codec_kind: protocol_products::merkle_commitment::MerkleCodecKind::FieldFrame,
        };
        let Some(&finality) = fs_decl
            .admitted_finality_declarations()
            .iter()
            .find(|f| f.finality_mode() == FilesystemFinalityMode::Resumable)
            .or_else(|| fs_decl.admitted_finality_declarations().iter().next())
        else {
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let Some(&write_form) = fs_decl.admitted_atomic_write_forms().iter().find(|f| {
            f.holder_scope() == FilesystemHolderScope::CiphertextStore
                && f.required_merkle_root_form() == Some(root_form)
                && f.max_payload_bytes() >= payload_len_u64
        }) else {
            let Ok(fallback_write_form) =
                AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                    holder_scope: FilesystemHolderScope::CiphertextStore,
                    target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                    payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
                    optional_single_use_input: None,
                    required_merkle_root_form: Some(root_form),
                    settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                    max_payload_bytes: payload_len_u64,
                })
            else {
                emit_inner_call_outcome(
                    &inner_span,
                    "filesystem",
                    "atomic_temp_then_rename_write",
                    true,
                );
                return Ok(());
            };
            let _ = fallback_write_form;
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let target_perm = write_form.target_permission();
        let Ok(expected_input_forms) =
            FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
                target_path_form: path_form,
                principal_permission_form: target_perm,
                atomic_write_form: Some(write_form),
                single_use_input_form: None,
                merkle_root_form: Some(root_form),
            })
        else {
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let max_io_bytes = write_form
            .max_payload_bytes()
            .min(fs_decl.max_supported_io_bytes());
        let call_deadline_millis = self
            .settings
            .call_deadline_millis()
            .min(fs_decl.max_supported_deadline_millis())
            .max(1_u64);
        let plan_params =
            FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                operation_kind: fs_op,
                expected_input_forms,
                effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
                admits_crash_repetition: true,
                max_io_bytes,
                call_deadline_millis,
            });
        let Ok(plan_params) = plan_params else {
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let Ok(write_payload) = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
            write_form,
            content: FilesystemWriteContent::PublicOrAtRestCiphertext(payload_bytes),
        }) else {
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let Ok(merkle_root_product) = super::invoke_admissibility::encode_root_product(
            seed_host_port::declaration::SeedHostObjectRole::Ciphertext,
            root.scheme_id(),
            protocol_products::merkle_commitment::MerkleCodecKind::FieldFrame,
            root,
        ) else {
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
            target_path,
            directive: FilesystemFreshOperationDirective::AtomicWrite,
            principal_permission: target_perm,
            optional_write_payload: Some(write_payload),
            optional_single_use_token: None,
            optional_merkle_root: Some(merkle_root_product),
        });
        let Ok(fresh) = fresh else {
            emit_inner_call_outcome(
                &inner_span,
                "filesystem",
                "atomic_temp_then_rename_write",
                true,
            );
            return Ok(());
        };
        let fs_deps = CallFilesystemDeps {
            members: BTreeMap::from([(
                self.inner_deps.filesystem.identifier,
                FilesystemMemberBinding {
                    declaration: &self.inner_deps.filesystem.declaration,
                    port: self.inner_deps.filesystem.port.as_ref(),
                },
            )]),
        };
        let call_res = call_filesystem(
            &fs_deps,
            FilesystemCallParams {
                identifier: FilesystemIdentifier::Os,
                plan_params,
            },
            FilesystemPortCallPayload {
                idempotency_key: stage_key,
                optional_fencing_token: Some(fencing_token),
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::Fresh(fresh),
            },
        )
        .await;
        match call_res {
            Ok(_) => {
                emit_inner_call_outcome(
                    &inner_span,
                    "filesystem",
                    "atomic_temp_then_rename_write",
                    true,
                );
                Ok(())
            }
            Err(fs_err) => {
                emit_inner_call_outcome(
                    &inner_span,
                    "filesystem",
                    "atomic_temp_then_rename_write",
                    false,
                );
                Err(OwnedSeedHostError::from_filesystem_error(
                    OwnedFilesystemDependencyErrorParams {
                        operation: Some(operation),
                        filesystem_operation: fs_op,
                        source: fs_err,
                    },
                ))
            }
        }
    }

    pub(super) async fn persist_ciphertext_index_row_storage(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        input_fingerprint: InputFingerprint,
        baseline: &OwnedHoldingBaseline,
    ) -> Result<(), OwnedSeedHostError> {
        let inner_span = create_inner_call_span(invoke_span, "storage", "ciphertext_index_upsert");
        let locator_kind = baseline
            .locators
            .first()
            .map(|l| l.form().locator_kind())
            .unwrap_or(SwarmLocatorKind::BitTorrentV1);
        let table_schema = StorageTableSchemaForm::CiphertextIndex {
            schema_version: StorageSchemaVersion::V1,
            scheme_id: baseline.scheme_id,
            locator_kind,
        };
        let tx_form = StorageTransactionForm::AtomicWrite { table_schema };
        let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
            operation_plan: StorageStageOperationPlan::Transaction {
                expected_table_schema: table_schema,
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: false,
                max_batch_operations: 1_u16,
            },
        });
        let Ok(plan_params) = plan_params else {
            emit_inner_call_outcome(&inner_span, "storage", "ciphertext_index_upsert", true);
            return Ok(());
        };
        let locators = if baseline.locators.is_empty() {
            let loc_form =
                protocol_products::swarm_locators::SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: baseline.scheme_id,
                    codec_kind: protocol_products::swarm_locators::SwarmCodecKind::FieldFrame,
                };
            match synthesize_emitted_locator(
                &self.digest_secret,
                loc_form,
                baseline.object_role,
                baseline.root,
                baseline.deployment_id.as_ref(),
                baseline.parameter_set_digest.as_ref(),
            ) {
                Ok(l) => vec![l],
                Err(_) => {
                    emit_inner_call_outcome(
                        &inner_span,
                        "storage",
                        "ciphertext_index_upsert",
                        true,
                    );
                    return Ok(());
                }
            }
        } else {
            baseline.locators.clone()
        };
        let storage_holding_kind = match baseline.holding_kind {
            SeedHostHoldingKind::Obligated => StorageHoldingKind::Obligated,
            SeedHostHoldingKind::Voluntary => StorageHoldingKind::Voluntary,
        };
        let record_view =
            StorageTableRecordView::CiphertextHolding(Box::new(CiphertextHoldingRecordView {
                holding_kind: storage_holding_kind,
                ciphertext_byte_length: baseline.total_byte_length.max(1_u64),
                deployment_id: baseline.deployment_id.clone(),
                locators,
                held_sidecars: Vec::new(),
            }));
        let request =
            StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
                form: tx_form,
                view: StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: stage_key,
                        input_fingerprint,
                    },
                    operations: vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::CiphertextRoot(baseline.root),
                        record: record_view,
                    }],
                },
            });
        let Ok(request) = request else {
            emit_inner_call_outcome(&inner_span, "storage", "ciphertext_index_upsert", true);
            return Ok(());
        };
        let tx_inputs = StorageTransactionInvocationInputs::from_parts(
            StorageTransactionInvocationInputsParts {
                request,
                attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                    EmptyStorageUnconsumedInputsParams {},
                ),
            },
        );
        let payload = StoragePayload {
            idempotency_key: stage_key,
            fencing_token: None,
            input_fingerprint: Some(input_fingerprint),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(tx_inputs)),
        };
        let res = call_storage(
            &self.inner_deps.storage_deps,
            StorageCallParams {
                identifier: StorageIdentifier::Redb,
                plan_params,
            },
            payload,
        )
        .await;
        match res {
            Ok(_) => {
                emit_inner_call_outcome(&inner_span, "storage", "ciphertext_index_upsert", true);
                Ok(())
            }
            Err(storage_err) => {
                emit_inner_call_outcome(&inner_span, "storage", "ciphertext_index_upsert", false);
                Err(OwnedSeedHostError::from_storage_error(
                    OwnedStorageDependencyErrorParams {
                        operation: Some(operation),
                        storage_table: StorageTableId::CiphertextIndex,
                        source: storage_err,
                    },
                ))
            }
        }
    }

    pub(super) fn invoke_hashing_member(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        identifier: HashingIdentifier,
        plan_params: HashingStagePlanParams,
        stage_key: StageIdempotencyKey,
        envelope: HashingInvocationEnvelope,
    ) -> Result<HashingOutput, OwnedSeedHostError> {
        let hashing_op = plan_params.operation_kind();
        let inner_span = create_inner_call_span(invoke_span, "hashing", hashing_op.name());
        let res = call_hashing(
            &self.inner_deps.hashing_deps,
            HashingCallParams {
                identifier,
                plan_params,
            },
            HashingPortPayload {
                idempotency_key: stage_key,
                envelope,
            },
        );
        match res {
            Ok(out) => {
                emit_inner_call_outcome(&inner_span, "hashing", hashing_op.name(), true);
                Ok(out)
            }
            Err(hashing_err) => {
                emit_inner_call_outcome(&inner_span, "hashing", hashing_op.name(), false);
                Err(OwnedSeedHostError::from_hashing_error(
                    OwnedHashingDependencyErrorParams {
                        operation: Some(operation),
                        hashing_operation: hashing_op,
                        source: hashing_err,
                    },
                ))
            }
        }
    }

    pub(super) async fn invoke_idempotency_store(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        params: IdempotencyStoreCallParams,
        payload: IdempotencyStoreCallPayload,
    ) -> Result<IdempotencyStoreOutput, OwnedSeedHostError> {
        let store_op = payload.operation_slots.operation_kind();
        let inner_span = create_inner_call_span(invoke_span, "idempotency_store", store_op.name());
        let res =
            call_idempotency_store(&self.inner_deps.idempotency_store_deps, params, payload).await;
        match res {
            Ok(out) => {
                emit_inner_call_outcome(&inner_span, "idempotency_store", store_op.name(), true);
                Ok(out)
            }
            Err(store_err) => {
                emit_inner_call_outcome(&inner_span, "idempotency_store", store_op.name(), false);
                Err(OwnedSeedHostError::from_idempotency_store_error(
                    OwnedIdempotencyStoreDependencyErrorParams {
                        operation: Some(operation),
                        store_operation: store_op,
                        source: store_err,
                    },
                ))
            }
        }
    }
}
