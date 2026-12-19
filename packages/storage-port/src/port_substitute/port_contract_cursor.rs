//! Deterministic call-metadata cursor, plan builders, single-use recovery vector builders, and distinct sample
//! extractors for [`super::run_storage_port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, CompositeInputFingerprintParams, FencingToken,
    IdempotencyScopeKind, InputFingerprint, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
};

use crate::acceptance::ADMITTED_STORAGE_IDEMPOTENCY_SCOPES;
use crate::declaration::{
    DecodeStorageTransactionRequestParams, MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH,
    STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketConstructorParams, StorageCheckpointForm, StorageDeclaration,
    StorageFormSampleParamsOverrides, StorageKeyedRecordEntryView, StoragePlanParams,
    StoragePlanParamsConstructorParams, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableOperationView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestView, build_storage_form_sample_params,
    build_storage_transaction_request_form_samples,
};
use crate::error::{
    StorageSingleUseInput, StorageUnconsumedInputs, StorageUnconsumedInputsConstructorParams,
    build_deployment_id_single_use_input,
};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsConstructorParams,
};

use super::interface_contract::{
    InternalPortEntriesReturn, InternalPortFencingTokenReturn, InternalPortFingerprintReturn,
    InternalPortPayloadReturn, InternalPortPlanReturn, InternalPortSingleUseVecReturn,
    InternalPortStageKeyReturn, InternalPortTicketBuildReturn, InternalPortUnconsumedReturn,
    PortContractCallCursor,
};
use super::port_contract_draws::expand_port_chacha_seed;

const DEFAULT_PORT_TIMESTAMP_BASE: u64 = 1_700_000_000_000;

impl PortContractCallCursor {
    pub(super) fn new(base_seed: u64) -> Self {
        Self {
            base_seed,
            next_call_ordinal: 1,
            next_checkpoint_ordinal: 1,
            current_fencing_token: FencingToken::initial(),
        }
    }

    pub(super) fn next_admitted_stage_key(&mut self) -> InternalPortStageKeyReturn {
        let ordinal = self.next_call_ordinal;
        self.next_call_ordinal = self.next_call_ordinal.saturating_add(1);
        let scope_idx = usize::try_from(ordinal & 3_u64).unwrap_or(0_usize);
        let scope_kind: IdempotencyScopeKind = ADMITTED_STORAGE_IDEMPOTENCY_SCOPES[scope_idx];
        let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
        correlation_id[0..8].copy_from_slice(&self.base_seed.to_be_bytes());
        correlation_id[8..16].copy_from_slice(&ordinal.to_be_bytes());
        correlation_id[31] = 0xB7_u8;
        let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
        stage_identity_digest[0..8].copy_from_slice(&ordinal.to_be_bytes());
        stage_identity_digest[8..16].copy_from_slice(&self.base_seed.rotate_left(19).to_be_bytes());
        stage_identity_digest[63] = 0x7B_u8;
        let issued_at_unix_millis = DEFAULT_PORT_TIMESTAMP_BASE
            .saturating_add(ordinal)
            .max(MIN_STORAGE_UNIX_MILLIS);
        StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id,
            stage_identity_digest,
            issued_at_unix_millis,
        })
        .map_err(|err| format!("StageIdempotencyKey::try_new failed: {err}"))
    }

    pub(super) fn next_fencing_token(&mut self) -> InternalPortFencingTokenReturn {
        let next = self
            .current_fencing_token
            .advance()
            .map_err(|err| format!("FencingToken::advance failed: {err}"))?;
        self.current_fencing_token = next;
        Ok(next)
    }

    pub(super) fn current_fencing_token(&self) -> FencingToken {
        self.current_fencing_token
    }

    pub(super) fn next_fingerprint(&mut self, tag_byte: u8) -> InternalPortFingerprintReturn {
        let ordinal = self.next_call_ordinal;
        self.next_call_ordinal = self.next_call_ordinal.saturating_add(1);
        let mut transcript = [0_u8; 24];
        transcript[0..8].copy_from_slice(&self.base_seed.to_be_bytes());
        transcript[8..16].copy_from_slice(&ordinal.to_be_bytes());
        transcript[16] = tag_byte;
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: &[0x6E_u8; 32],
            customization: b"chaintorrent.storage-port.port-contract.v1",
            public_input_bytes: &transcript,
            secret_digests: &[],
        })
        .map_err(|err| format!("InputFingerprint::from_components failed: {err}"))
    }

    pub(super) fn next_checkpoint_id(&mut self) -> [u8; STORAGE_BYTES64_WIDTH] {
        let ordinal = self.next_checkpoint_ordinal;
        self.next_checkpoint_ordinal = self.next_checkpoint_ordinal.saturating_add(1);
        let mut out = [0_u8; STORAGE_BYTES64_WIDTH];
        out[0..8].copy_from_slice(&self.base_seed.to_be_bytes());
        out[8..16].copy_from_slice(&ordinal.to_be_bytes());
        out[63] = 0xD4_u8;
        out
    }
}

pub(super) fn plan_for_transaction(
    form: StorageTransactionForm,
    max_batch_operations: u16,
) -> InternalPortPlanReturn {
    StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: form.table_schema(),
            required_mode: form.mode(),
            requires_fencing_token: form.requires_fencing_token(),
            max_batch_operations,
        },
    })
    .map_err(|err| format!("StoragePlanParams::try_new failed for tx: {err}"))
}

pub(super) fn plan_for_checkpoint(form: StorageCheckpointForm) -> InternalPortPlanReturn {
    StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Checkpoint {
            target_store_root: form.store_root(),
            operation_kind: form.operation_kind(),
            source_or_active_version: form.source_or_active_version(),
            target_version: form.target_version(),
        },
    })
    .map_err(|err| format!("StoragePlanParams::try_new failed for cp: {err}"))
}

pub(super) fn select_scoped_checkpoint_schemas(
    declaration: &StorageDeclaration,
    checkpoint_form: StorageCheckpointForm,
    candidates: &BTreeSet<StorageTableSchemaForm>,
) -> BTreeSet<StorageTableSchemaForm> {
    let target_root = checkpoint_form.store_root();
    let expected_ver = checkpoint_form.source_or_active_version();
    let root_and_ver: BTreeSet<StorageTableSchemaForm> = declaration
        .accepted_table_schemas()
        .iter()
        .copied()
        .filter(|s| s.store_root() == target_root && s.schema_version() == expected_ver)
        .collect();
    if !root_and_ver.is_empty() {
        let intersected: BTreeSet<StorageTableSchemaForm> =
            candidates.intersection(&root_and_ver).copied().collect();
        if !intersected.is_empty() {
            return intersected;
        }
        let wanted = candidates.len().clamp(1, root_and_ver.len());
        return root_and_ver.into_iter().take(wanted).collect();
    }
    let ver_only: BTreeSet<StorageTableSchemaForm> = declaration
        .accepted_table_schemas()
        .iter()
        .copied()
        .filter(|s| s.schema_version() == expected_ver)
        .collect();
    if !ver_only.is_empty() {
        let intersected: BTreeSet<StorageTableSchemaForm> =
            candidates.intersection(&ver_only).copied().collect();
        if !intersected.is_empty() {
            return intersected;
        }
        let wanted = candidates.len().clamp(1, ver_only.len());
        return ver_only.into_iter().take(wanted).collect();
    }
    candidates.clone()
}

const fn non_zero_tag(candidate: u8, fallback: u8) -> u8 {
    if candidate == 0 { fallback } else { candidate }
}

pub(super) fn build_non_secret_single_use_vec(tag: u8) -> InternalPortSingleUseVecReturn {
    let fill_a = non_zero_tag(tag, 0x39_u8);
    let fill_b = non_zero_tag(fill_a ^ 0x2D_u8, 0x5C_u8);
    let fill_c = non_zero_tag(fill_a ^ 0x4E_u8, 0x6F_u8);
    let deploy_input =
        build_deployment_id_single_use_input(SingleUseDeploymentIdConstructorParamsOverrides {
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([fill_a; BYTES64_IDENTIFIER_BYTES]),
            })),
            ..SingleUseDeploymentIdConstructorParamsOverrides::default()
        });
    let ticket = SingleUseStorageCheckpointTicket::try_new(
        SingleUseStorageCheckpointTicketConstructorParams {
            checkpoint_form: StorageCheckpointForm::PrepareMigration {
                store_root: StorageRootIdentifier::JobStore,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            },
            view: SingleUseCheckpointTicketView {
                presence_nonce: [fill_b; STORAGE_PRESENCE_NONCE_BYTES],
                migration_target_commitment: [fill_c; STORAGE_BYTES64_WIDTH],
                issued_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
            },
        },
    )
    .map_err(|err| format!("SingleUseStorageCheckpointTicket::try_new failed: {err}"))?;
    let public_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
        material: SingleUseMaterial::Public(vec![fill_b; 32]),
    })
    .map_err(|err| format!("SingleUseWrapper::try_new failed: {err}"))?;
    Ok(vec![
        deploy_input,
        StorageSingleUseInput::CheckpointTicket(ticket),
        StorageSingleUseInput::BoundaryWrapper(public_wrapper),
    ])
}

pub(super) fn build_non_secret_unconsumed(tag: u8) -> InternalPortUnconsumedReturn {
    StorageUnconsumedInputs::try_new(StorageUnconsumedInputsConstructorParams {
        inputs: build_non_secret_single_use_vec(tag)?,
    })
    .map_err(|err| format!("StorageUnconsumedInputs::try_new failed: {err}"))
}

pub(super) fn build_secret_bearing_single_use_vec(tag: u8) -> InternalPortSingleUseVecReturn {
    let fill = non_zero_tag(tag, 0x8A_u8);
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![fill; 32]),
            },
        )),
    })
    .map_err(|err| format!("secret SingleUseWrapper::try_new failed: {err}"))?;
    Ok(vec![StorageSingleUseInput::BoundaryWrapper(wrapper)])
}

pub(super) fn build_ticket_from_view(
    checkpoint_form: StorageCheckpointForm,
    view: SingleUseCheckpointTicketView,
) -> InternalPortTicketBuildReturn {
    SingleUseStorageCheckpointTicket::try_new(SingleUseStorageCheckpointTicketConstructorParams {
        checkpoint_form,
        view,
    })
    .map_err(|err| format!("SingleUseStorageCheckpointTicket::try_new failed: {err}"))
}

pub(super) fn draw_distinct_upsert_entries(
    table_schema: StorageTableSchemaForm,
    sample_seed: u64,
) -> InternalPortEntriesReturn {
    let write_form = StorageTransactionForm::AtomicWrite { table_schema };
    let seed = expand_port_chacha_seed(sample_seed, 0, 7_u8);
    let samples = build_storage_transaction_request_form_samples(
        write_form,
        build_storage_form_sample_params(StorageFormSampleParamsOverrides {
            seeded_cases: Some(0),
            seed: Some(seed),
        }),
    );
    let sample = samples
        .get(1)
        .or_else(|| samples.first())
        .ok_or_else(|| String::from("form samples returned empty Vec"))?;
    let decoded = sample
        .decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: write_form,
        })
        .map_err(|err| format!("form sample decode_receipt failed: {err}"))?;
    let mut entries = Vec::with_capacity(decoded.view.operations.len());
    for op in decoded.view.operations {
        if let StorageTableOperationView::UpsertRecord { key, record } = op {
            entries.push(StorageKeyedRecordEntryView { key, record });
        }
    }
    if entries.len() < 3 {
        return Err(String::from(
            "expected at least 3 distinct UpsertRecord entries from boundary form sample",
        ));
    }
    Ok(entries)
}

pub(super) fn build_coherent_tx_payload(
    cursor: &mut PortContractCallCursor,
    tx_form: StorageTransactionForm,
    operations: Vec<StorageTableOperationView>,
    attached_single_use_inputs: Vec<StorageSingleUseInput>,
    fp_tag: u8,
) -> InternalPortPayloadReturn {
    let stage_key = cursor.next_admitted_stage_key()?;
    let (fencing, fencing_token, input_fingerprint) = match tx_form {
        StorageTransactionForm::ReadSnapshot { .. } => {
            (StorageTransactionFencingView::ReadOnly, None, None)
        }
        StorageTransactionForm::AtomicWrite { .. } => {
            let fp = cursor.next_fingerprint(fp_tag)?;
            (
                StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: stage_key,
                    input_fingerprint: fp,
                },
                None,
                Some(fp),
            )
        }
        StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
            let tok = cursor.next_fencing_token()?;
            let fp = cursor.next_fingerprint(fp_tag)?;
            (
                StorageTransactionFencingView::LeaseFenced {
                    idempotency_key: stage_key,
                    fencing_token: tok,
                    input_fingerprint: fp,
                },
                Some(tok),
                Some(fp),
            )
        }
    };
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing,
                operations,
            },
        })
        .map_err(|err| format!("StorageTransactionRequestProduct::try_new failed: {err}"))?;
    let tx_inputs = StorageTransactionInvocationInputs::try_new(
        StorageTransactionInvocationInputsConstructorParams {
            request,
            attached_single_use_inputs,
        },
    )
    .map_err(|err| format!("StorageTransactionInvocationInputs::try_new failed: {err}"))?;
    Ok(StoragePayload {
        idempotency_key: stage_key,
        fencing_token,
        input_fingerprint,
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(tx_inputs)),
    })
}
