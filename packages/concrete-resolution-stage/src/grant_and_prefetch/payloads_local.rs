//! Production inner-port payload builders for local CAS, ingest, storage, clock, and hashing calls inside [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use cas_port::port::{
    CasCallPayload, CasInput, CasInspectCachePolicyInput, CasInvocationEnvelope, CasOperationInput,
    CasServeHitInput,
};
use clock_port::call::{CallClockParams, CallClockPayload};
use clock_port::declaration::{
    ClockRequestForm, ClockRequestProduct, ClockRequestView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingInput,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use ingest_port::call::{IngestCallParams, IngestCallPayload};
use ingest_port::declaration::{
    TarballFetchRequestView, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballView,
};
use ingest_port::port::{IngestInput, IngestInvocationEnvelope};
use package_host_port::declaration::{
    CanonicalTarballUrl, CanonicalTarballUrlConstructorParams, PackageAliasKey,
    PackageAliasKeyConstructorParams,
};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::key_commitment::{
    TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView, WebPkiTlsProfileView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MerkleCodecKind, MerkleRoot, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::swarm_locators::{SwarmLocatorKind, SwarmLocatorProduct, SwarmLocatorScope};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError,
};
use storage_port::call::StorageCallParams;
use storage_port::declaration::{
    CiphertextHoldingRecordView, HeldSidecarBindingView, STORAGE_BYTES64_WIDTH, StorageHoldingKind,
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTableSchemaForm, StorageTransactionFencingView,
    StorageTransactionForm, StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionRequestView,
    TransactionalMetadataRecordView,
};
use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsParts,
};

use crate::error::HedgedResolutionError;

pub(super) fn mode_mismatch_err(operating_mode: ResolutionOperatingMode) -> HedgedResolutionError {
    HedgedResolutionError::StageDeclaration(Box::new(
        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch { operating_mode },
    ))
}

/// Builds a `CasCallPayload` invoking `InspectCachePolicy` for active `PlaintextCas` readiness probing.
pub(super) fn build_cas_inspect_payload(idempotency_key: StageIdempotencyKey) -> CasCallPayload {
    CasCallPayload {
        idempotency_key,
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input: CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
            single_use_ticket: None,
        })),
    }
}

/// Builds a `CasCallPayload` invoking `ServeHit` for `target_root` during per-asset independence checks.
pub(super) fn build_cas_serve_payload(
    target_root: CtMerkle512Root,
    idempotency_key: StageIdempotencyKey,
    operating_mode: ResolutionOperatingMode,
) -> Result<CasCallPayload, HedgedResolutionError> {
    let target_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic {
            root: target_root.into_merkle_root(),
        },
    })
    .map_err(|_| mode_mismatch_err(operating_mode))?;
    Ok(CasCallPayload {
        idempotency_key,
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input: CasOperationInput::ServeHit(CasServeHitInput {
                target_root: target_product,
            }),
            single_use_ticket: None,
        })),
    })
}

/// Builds an `IngestCallPayload` executing a bounded active readiness probe against `IngestEndpoint`.
pub(super) fn build_ingest_probe_payload(
    ingest_params: &IngestCallParams,
    idempotency_key: StageIdempotencyKey,
    operating_mode: ResolutionOperatingMode,
) -> Result<IngestCallPayload, HedgedResolutionError> {
    let plan = ingest_params.plan_params;
    let alias_key = PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
        specifier: "health-probe@1.0.0".to_owned(),
    })
    .map_err(|_| mode_mismatch_err(operating_mode))?;
    let canonical_tarball_url =
        CanonicalTarballUrl::try_new(CanonicalTarballUrlConstructorParams {
            url: "https://registry.npmjs.org/health-probe/-/health-probe-1.0.0.tgz".to_owned(),
        })
        .map_err(|_| mode_mismatch_err(operating_mode))?;
    let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
            primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
            fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
            cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
            peer_authentication_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
            classical_only_ecdhe_enabled: false,
            kyber_draft_enabled: false,
            fips203_ek_validation_required: true,
            hedged_encapsulation_rng_required: true,
            zero_rtt_early_data_enabled: false,
        }),
    })
    .map_err(|_| mode_mismatch_err(operating_mode))?;
    let form_descriptor = UpstreamTarballFormDescriptor::FetchRequest {
        source_id: plan.source_id,
        namespace: plan.namespace,
        tarball_ceiling: plan.tarball_ceiling,
        call_budget: plan.call_budget,
        mutability_posture: plan.mutability_posture,
        tls_profile_form: plan.tls_profile_form,
    };
    let product = UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
        form_descriptor,
        view: UpstreamTarballView::FetchRequest(TarballFetchRequestView {
            alias_key,
            canonical_tarball_url,
            expected_lockfile_integrity: None,
            tls_profile,
        }),
    })
    .map_err(|_| mode_mismatch_err(operating_mode))?;
    Ok(IngestCallPayload {
        stage_idempotency_key: idempotency_key,
        envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(product)),
    })
}

/// Builds a `CallClockPayload` aligned with `clock_params.plan_params.requested_form`.
pub(super) fn build_clock_payload(
    clock_params: &CallClockParams,
    idempotency_key: StageIdempotencyKey,
    attempt_index: u32,
    operating_mode: ResolutionOperatingMode,
) -> Result<CallClockPayload, HedgedResolutionError> {
    let form = clock_params.plan_params.requested_form;
    let view = match form {
        ClockRequestForm::WallClockSample => ClockRequestView::WallClockSample,
        ClockRequestForm::MonotonicSample => ClockRequestView::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockRequestView::FreshnessWindowCheck {
            anchor_millis: 1_700_000_000_000_u64,
            require_nonzero_unix_anchor: true,
        },
        ClockRequestForm::RetryBackoffWait(bounds) => ClockRequestView::RetryBackoffWait {
            attempt_index,
            jitter_millis: 0_u64,
            computed_wait_millis: bounds.base_delay_millis(),
        },
    };
    let request = ClockRequestProduct::encode(EncodeClockRequestParams { form, view })
        .map_err(|_| mode_mismatch_err(operating_mode))?;
    Ok(CallClockPayload {
        idempotency_key,
        envelope: ClockInvocationEnvelope::Fresh(request),
    })
}

/// Builds a `HashingPortPayload` for `CommitMerkle` over verified ciphertext/sidecar bytes.
pub(super) fn build_hashing_commit_payload(
    bytes: Vec<u8>,
    idempotency_key: StageIdempotencyKey,
) -> Result<HashingPortPayload, HedgedResolutionError> {
    let max_payload_bytes = u32::try_from(bytes.len()).unwrap_or(u32::MAX).max(1_u32);
    let input_product =
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: HashingByteInputRole::AsServedPlaintext,
                max_payload_bytes,
            },
            view: HashingByteInputView {
                input_role: HashingByteInputRole::AsServedPlaintext,
                payload_bytes: bytes,
            },
        })
        .map_err(|_| mode_mismatch_err(ResolutionOperatingMode::DefaultHedged))?;
    Ok(HashingPortPayload {
        idempotency_key,
        envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
            payload_bytes: input_product,
            verification_secret: None,
        }),
    })
}

/// Builds a `ReadOnlySnapshot` storage call targeting `table_schema` with a `Bytes64Key`.
pub(super) fn build_storage_bytes64_read_payload(
    table_schema: StorageTableSchemaForm,
    key_bytes: [u8; STORAGE_BYTES64_WIDTH],
    storage_read_params: &StorageCallParams,
    idempotency_key: StageIdempotencyKey,
    operating_mode: ResolutionOperatingMode,
) -> Result<(StorageCallParams, StoragePayload), HedgedResolutionError> {
    let read_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: table_schema,
            required_mode: StorageTransactionMode::ReadOnlySnapshot,
            requires_fencing_token: false,
            max_batch_operations: 1_u16,
        },
    })
    .map_err(|_| mode_mismatch_err(operating_mode))?;
    let call_params = StorageCallParams {
        identifier: storage_read_params.identifier,
        plan_params: read_plan,
    };
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: StorageTransactionForm::ReadSnapshot { table_schema },
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::ReadOnly,
                operations: vec![StorageTableOperationView::GetByKey {
                    key: StorageTableKeyView::Bytes64Key(key_bytes),
                }],
            },
        })
        .map_err(|_| mode_mismatch_err(operating_mode))?;
    let inputs =
        StorageTransactionInvocationInputs::from_parts(StorageTransactionInvocationInputsParts {
            request,
            attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    Ok((
        call_params,
        StoragePayload {
            idempotency_key,
            fencing_token: None,
            input_fingerprint: None,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(inputs)),
        },
    ))
}

/// Builds an atomic write storage call targeting a `TransactionalMetadata` table (`Requests`, `Independence`, `Health`, `Resolutions`) with `stage_idempotency_key: None`.
pub(super) struct StorageMetadataWriteSpec<'a> {
    pub(super) table_schema: StorageTableSchemaForm,
    pub(super) key_bytes: [u8; STORAGE_BYTES64_WIDTH],
    pub(super) updated_at_unix_millis: u64,
    pub(super) canonical_data_bytes: Vec<u8>,
    pub(super) storage_write_params: &'a StorageCallParams,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) operating_mode: ResolutionOperatingMode,
}

pub(super) fn build_storage_metadata_write_payload(
    spec: StorageMetadataWriteSpec<'_>,
) -> Result<(StorageCallParams, StoragePayload), HedgedResolutionError> {
    let requires_fencing = spec.fencing_token.is_some();
    let write_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: spec.table_schema,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: requires_fencing,
            max_batch_operations: 1_u16,
        },
    })
    .map_err(|_| mode_mismatch_err(spec.operating_mode))?;
    let call_params = StorageCallParams {
        identifier: spec.storage_write_params.identifier,
        plan_params: write_plan,
    };
    let (tx_form, fencing) = match spec.fencing_token {
        Some(fencing_token) => (
            StorageTransactionForm::LeaseFencedAtomicWrite {
                table_schema: spec.table_schema,
            },
            StorageTransactionFencingView::LeaseFenced {
                idempotency_key: spec.idempotency_key,
                fencing_token,
                input_fingerprint: spec.input_fingerprint,
            },
        ),
        None => (
            StorageTransactionForm::AtomicWrite {
                table_schema: spec.table_schema,
            },
            StorageTransactionFencingView::StageIdempotent {
                idempotency_key: spec.idempotency_key,
                input_fingerprint: spec.input_fingerprint,
            },
        ),
    };
    let record =
        StorageTableRecordView::TransactionalMetadata(Box::new(TransactionalMetadataRecordView {
            record_schema_version: StorageSchemaVersion::V1,
            settlement_tier: None,
            stage_idempotency_key: None,
            updated_at_unix_millis: spec.updated_at_unix_millis.max(1_u64),
            canonical_data_bytes: spec.canonical_data_bytes,
        }));
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing,
                operations: vec![StorageTableOperationView::UpsertRecord {
                    key: StorageTableKeyView::Bytes64Key(spec.key_bytes),
                    record,
                }],
            },
        })
        .map_err(|_| mode_mismatch_err(spec.operating_mode))?;
    let inputs =
        StorageTransactionInvocationInputs::from_parts(StorageTransactionInvocationInputsParts {
            request,
            attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    Ok((
        call_params,
        StoragePayload {
            idempotency_key: spec.idempotency_key,
            fencing_token: spec.fencing_token,
            input_fingerprint: Some(spec.input_fingerprint),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(inputs)),
        },
    ))
}

/// Parameters for building a `StorageTableId::CiphertextIndex` upsert payload.
pub(super) struct CiphertextIndexWriteSpec<'a> {
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) locator_kind: SwarmLocatorKind,
    pub(super) ciphertext_root: MerkleRoot,
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) storage_write_params: &'a StorageCallParams,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) fencing_token: FencingToken,
}

/// Builds a lease-fenced `StorageTableId::CiphertextIndex` write payload recording verified voluntary ciphertext and sidecar holdings.
pub(super) fn build_storage_ciphertext_index_write_payload(
    spec: CiphertextIndexWriteSpec<'_>,
) -> Result<(StorageCallParams, StoragePayload), HedgedResolutionError> {
    let table_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: spec.scheme_id,
        locator_kind: spec.locator_kind,
    };
    let write_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: table_schema,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: true,
            max_batch_operations: 1_u16,
        },
    })
    .map_err(|_| mode_mismatch_err(ResolutionOperatingMode::DefaultHedged))?;
    let call_params = StorageCallParams {
        identifier: spec.storage_write_params.identifier,
        plan_params: write_plan,
    };
    let scoped_deployment_id = match spec.locators.first().map(|loc| loc.form().scope()) {
        Some(SwarmLocatorScope::RootOnly) => None,
        Some(SwarmLocatorScope::DeploymentCiphertext | SwarmLocatorScope::DeploymentSidecar)
        | None => Some(spec.deployment_id),
    };
    let record = StorageTableRecordView::CiphertextHolding(Box::new(CiphertextHoldingRecordView {
        holding_kind: StorageHoldingKind::Voluntary,
        ciphertext_byte_length: 4_096_u64,
        deployment_id: scoped_deployment_id,
        locators: spec.locators,
        held_sidecars: vec![HeldSidecarBindingView {
            parameter_set_digest: spec.parameter_set_digest,
            sidecar_root: spec.ciphertext_root,
        }],
    }));
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: StorageTransactionForm::LeaseFencedAtomicWrite { table_schema },
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::LeaseFenced {
                    idempotency_key: spec.idempotency_key,
                    fencing_token: spec.fencing_token,
                    input_fingerprint: spec.input_fingerprint,
                },
                operations: vec![StorageTableOperationView::UpsertRecord {
                    key: StorageTableKeyView::CiphertextRoot(spec.ciphertext_root),
                    record,
                }],
            },
        })
        .map_err(|_| mode_mismatch_err(ResolutionOperatingMode::DefaultHedged))?;
    let inputs =
        StorageTransactionInvocationInputs::from_parts(StorageTransactionInvocationInputsParts {
            request,
            attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    Ok((
        call_params,
        StoragePayload {
            idempotency_key: spec.idempotency_key,
            fencing_token: Some(spec.fencing_token),
            input_fingerprint: Some(spec.input_fingerprint),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(inputs)),
        },
    ))
}
