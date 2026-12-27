//! Helper functions for [`super::grant_batch`] handling pre-custody intent validation, Resolutions dead-root lookup, and lease-fenced submission/settlement.

use std::collections::{BTreeSet, VecDeque};

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use chain_forms_port::call::call_chain_forms;
use chain_forms_port::port::ChainFormsOutput;
use clock_port::call::read_clock;
use clock_port::declaration::ClockTimestampView;
use idempotency_store_port::call::call_idempotency_store;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseAcquisitionDecision};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct, SignedIntentReceiptParams,
};
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::{
    DurableGrantRequestState, EnqueuedGrantRequestBatchOutput,
    EnqueuedGrantRequestBatchOutputConstructorParams, GrantRequestAssetDisposition,
    ResolutionOperatingMode, ResolutionStageDeclarationError, ResolutionStageExecutionContext,
    ResolutionStageOutputForm, ResolutionStageUnconsumedSignedIntentsParams,
    ResolutionStageUnconsumedSingleUseInputs,
};
use storage_port::call::{StorageCallParams, call_storage};
use storage_port::declaration::{
    DecodeStorageTransactionResponseParams, StorageSchemaVersion, StorageTableRecordView,
    StorageTableSchemaForm, StorageTransactionResponseView,
};
use storage_port::port::StorageOutput;
use submission_port::call::call_submission;
use submission_port::declaration::{
    SubmissionDeduplicationKey, SubmissionFundingMode, SubmissionPaymentClassForm,
};

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::interface::{
    EnqueueGrantRequestBatchError, EnqueueGrantRequestBatchReturn, GrantAndPrefetchDeps,
    GrantAndPrefetchRemoteDeps, LocalHealthCallConfig, RemoteGrantAndPrefetchCallConfig,
};
use super::payloads_local::{
    StorageMetadataWriteSpec, build_clock_payload, build_storage_bytes64_read_payload,
    build_storage_metadata_write_payload, mode_mismatch_err,
};
use super::payloads_remote::{
    build_acquire_lease_payload, build_extract_signed_intent_payload, build_settle_outcome_payload,
    build_submission_custody_resume_payload, derive_idempotency_call_params,
    split_chain_forms_error,
};

pub(super) fn err_with_intents(
    error: HedgedResolutionError,
    signed_intents: Vec<SignedIntentProduct>,
) -> EnqueueGrantRequestBatchError {
    EnqueueGrantRequestBatchError {
        error,
        unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::from_signed_intents(
            ResolutionStageUnconsumedSignedIntentsParams { signed_intents },
        ),
    }
}

pub(super) fn err_empty_inputs(error: HedgedResolutionError) -> EnqueueGrantRequestBatchError {
    EnqueueGrantRequestBatchError {
        error,
        unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
    }
}

/// Validates every `SignedIntentProduct` via `decode_receipt` and `call_chain_forms` (`ExtractSignedIntentTranscript`), returning validated intents and the first deduplication key without dropping custody on refusal.
pub(super) fn validate_signed_intents_batch(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    signed_intent_form: SignedIntentFormDescriptor,
    stage_key: StageIdempotencyKey,
    signed_intents: Vec<SignedIntentProduct>,
) -> Result<
    (Vec<SignedIntentProduct>, Option<SubmissionDeduplicationKey>),
    EnqueueGrantRequestBatchError,
> {
    let mut pending: VecDeque<SignedIntentProduct> = signed_intents.into_iter().collect();
    let mut validated = Vec::with_capacity(pending.len());
    let mut first_dedup_key: Option<SubmissionDeduplicationKey> = None;

    while let Some(intent) = pending.pop_front() {
        let decoded_view = match intent.decode_receipt(SignedIntentReceiptParams {
            accepted_form: signed_intent_form,
        }) {
            Ok(view) => view,
            Err(_) => {
                validated.push(intent);
                validated.extend(pending);
                return Err(err_with_intents(
                    mode_mismatch_err(ResolutionOperatingMode::DefaultHedged),
                    validated,
                ));
            }
        };
        if first_dedup_key.is_none() {
            match SubmissionDeduplicationKey::from_signed_intent_view(&decoded_view) {
                Ok(key) => first_dedup_key = Some(key),
                Err(_) => {
                    validated.push(intent);
                    validated.extend(pending);
                    return Err(err_with_intents(
                        mode_mismatch_err(ResolutionOperatingMode::DefaultHedged),
                        validated,
                    ));
                }
            }
        }
        let cf_payload = build_extract_signed_intent_payload(intent, stage_key);
        match call_chain_forms(
            remote_deps.chain_forms_deps,
            remote_config.chain_forms_params,
            cf_payload,
        ) {
            Ok(ChainFormsOutput::ExtractSignedIntentTranscript(extracted)) => {
                validated.push(extracted.signed_intent);
            }
            Ok(
                ChainFormsOutput::DerivePrincipal(_)
                | ChainFormsOutput::EncodeStatementTranscript(_)
                | ChainFormsOutput::EncodeUnsignedIntentTranscript(_)
                | ChainFormsOutput::AssembleSignedIntent(_),
            ) => {
                validated.extend(pending);
                return Err(err_with_intents(
                    mode_mismatch_err(ResolutionOperatingMode::DefaultHedged),
                    validated,
                ));
            }
            Err(cf_err) => {
                let (err_without_inputs, all_intents) =
                    split_chain_forms_error(cf_err, pending, validated);
                return Err(err_with_intents(
                    HedgedResolutionError::ChainForms(Box::new(err_without_inputs)),
                    all_intents,
                ));
            }
        }
    }
    Ok((validated, first_dedup_key))
}

pub(super) struct PartitionedBatchEntries {
    pub(super) submitted_asset_roots: BTreeSet<CtMerkle512Root>,
    pub(super) withdrawn_asset_roots: BTreeSet<CtMerkle512Root>,
    pub(super) priced_notice_asset_roots: BTreeSet<CtMerkle512Root>,
    pub(super) explicit_publisher_routed_roots: BTreeSet<CtMerkle512Root>,
    pub(super) has_queued: bool,
    pub(super) first_non_submitting: Option<(CtMerkle512Root, GrantRequestAssetDisposition)>,
}

pub(super) struct SubmitBatchSpec<'a> {
    pub(super) deps: &'a GrantAndPrefetchDeps<'a>,
    pub(super) remote_deps: GrantAndPrefetchRemoteDeps<'a>,
    pub(super) local_config: &'a LocalHealthCallConfig,
    pub(super) remote_config: RemoteGrantAndPrefetchCallConfig,
    pub(super) execution_context: ResolutionStageExecutionContext,
    pub(super) caller_fencing_token: FencingToken,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) requester_principal: protocol_products::deployment_identity::PrincipalId,
    pub(super) partitioned: PartitionedBatchEntries,
    pub(super) fallback_root: CtMerkle512Root,
    pub(super) validated_intents: Vec<SignedIntentProduct>,
    pub(super) first_dedup_key: Option<SubmissionDeduplicationKey>,
}

/// Acquires lease custody of `validated_intents`, submits the sponsored free batch, persists `Requests`, and settles the lease.
pub(super) async fn execute_lease_fenced_submission(
    spec: SubmitBatchSpec<'_>,
) -> EnqueueGrantRequestBatchReturn {
    let Some(deduplication_key) = spec.first_dedup_key else {
        return Err(err_empty_inputs(mode_mismatch_err(
            ResolutionOperatingMode::DefaultHedged,
        )));
    };
    if spec.validated_intents.is_empty() {
        return Err(err_empty_inputs(mode_mismatch_err(
            ResolutionOperatingMode::DefaultHedged,
        )));
    }
    if spec
        .remote_config
        .submission_params
        .plan_params
        .funding_mode()
        != SubmissionFundingMode::Sponsored
        || spec
            .remote_config
            .submission_params
            .plan_params
            .payment_class()
            != SubmissionPaymentClassForm::ZeroPricedFreePath
    {
        return Err(err_with_intents(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::BaseZeroPriceGuardRequired,
            )),
            spec.validated_intents,
        ));
    }

    let now_ms = match read_now_unix_millis(spec.deps, spec.local_config, spec.stage_key).await {
        Ok(ms) => ms,
        Err(err) => return Err(err_with_intents(err, spec.validated_intents)),
    };

    let acquire_params = derive_idempotency_call_params(
        &spec.remote_config.idempotency_store_params,
        IdempotencyStoreOperationKind::AcquireStageLease,
    );
    let acquire_payload = match build_acquire_lease_payload(
        spec.stage_key,
        spec.execution_context.input_fingerprint(),
        spec.validated_intents,
        now_ms,
    ) {
        Ok(p) => p,
        Err(err) => return Err(err_empty_inputs(err)),
    };
    let (active_fencing_token, commit_receipts) = match call_idempotency_store(
        spec.remote_deps.idempotency_store_deps,
        acquire_params,
        acquire_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                let receipts = grant
                    .custody_confirmations
                    .into_iter()
                    .map(|c| c.commit_receipt)
                    .collect();
                (grant.active_fencing_token, receipts)
            }
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                (spec.caller_fencing_token, Vec::new())
            }
        },
        Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => {
            return Err(err_empty_inputs(mode_mismatch_err(
                ResolutionOperatingMode::DefaultHedged,
            )));
        }
        Err(store_err) => {
            return Err(map_acquire_lease_error(
                store_err,
                spec.execution_context.idempotency_key(),
            ));
        }
    };

    let sub_payload = build_submission_custody_resume_payload(
        spec.execution_context.idempotency_key(),
        active_fencing_token,
        spec.execution_context.input_fingerprint(),
        deduplication_key,
        spec.remote_config.submission_tls_profile,
    );
    if let Err(sub_err) = call_submission(
        spec.remote_deps.submission_deps,
        spec.remote_config.submission_params,
        sub_payload,
    )
    .await
    {
        if sub_err.disposition().permits_single_use_recovery() {
            let split = sub_err.into_recovery_split();
            let recovered: Vec<SignedIntentProduct> =
                split.unconsumed_signed_intent.into_iter().collect();
            return Err(err_with_intents(
                HedgedResolutionError::Submission(Box::new(split.error_without_input)),
                recovered,
            ));
        }
        return Err(err_empty_inputs(HedgedResolutionError::Submission(
            Box::new(sub_err),
        )));
    }

    let first_root = *spec
        .partitioned
        .submitted_asset_roots
        .iter()
        .next()
        .unwrap_or(&spec.fallback_root);
    let (write_params, write_payload) =
        match build_storage_metadata_write_payload(StorageMetadataWriteSpec {
            table_schema: StorageTableSchemaForm::Requests {
                schema_version: StorageSchemaVersion::V1,
            },
            key_bytes: first_root.to_bytes(),
            updated_at_unix_millis: now_ms,
            canonical_data_bytes: b"GRANT_REQUEST_OPEN".to_vec(),
            storage_write_params: &spec.local_config.storage_write_params,
            idempotency_key: spec.stage_key,
            input_fingerprint: spec.execution_context.input_fingerprint(),
            fencing_token: Some(active_fencing_token),
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        }) {
            Ok(pair) => pair,
            Err(err) => return Err(err_empty_inputs(err)),
        };
    if let Err(st_err) = call_storage(
        spec.deps.local_deps.storage_deps,
        write_params,
        write_payload,
    )
    .await
    {
        return Err(err_empty_inputs(HedgedResolutionError::Storage(Box::new(
            st_err,
        ))));
    }

    let settle_params = derive_idempotency_call_params(
        &spec.remote_config.idempotency_store_params,
        IdempotencyStoreOperationKind::SettleStageOutcome,
    );
    let settle_payload = match build_settle_outcome_payload(
        &spec.remote_config.idempotency_store_params,
        spec.stage_key,
        active_fencing_token,
        spec.execution_context.input_fingerprint(),
        now_ms,
        b"GRANT_BATCH_OPEN".to_vec(),
    ) {
        Ok(p) => p,
        Err(err) => return Err(err_empty_inputs(err)),
    };
    if let Err(settle_err) = call_idempotency_store(
        spec.remote_deps.idempotency_store_deps,
        settle_params,
        settle_payload,
    )
    .await
    {
        return Err(err_empty_inputs(HedgedResolutionError::IdempotencyStore(
            Box::new(settle_err),
        )));
    }

    EnqueuedGrantRequestBatchOutput::try_new(EnqueuedGrantRequestBatchOutputConstructorParams {
        output_form: spec.output_form,
        requester_principal: spec.requester_principal,
        request_state: DurableGrantRequestState::Open,
        submitted_asset_roots: spec.partitioned.submitted_asset_roots,
        withdrawn_asset_roots: spec.partitioned.withdrawn_asset_roots,
        priced_notice_asset_roots: spec.partitioned.priced_notice_asset_roots,
        explicit_publisher_routed_roots: spec.partitioned.explicit_publisher_routed_roots,
        commit_receipts,
    })
    .map_err(|err| err_empty_inputs(HedgedResolutionError::StageDeclaration(Box::new(err))))
}

fn map_acquire_lease_error(
    store_err: idempotency_store_port::error::IdempotencyStoreError,
    idempotency_key: boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
) -> EnqueueGrantRequestBatchError {
    let lease_conflict_token = match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx)) => {
            Some(Some(ctx.active_fencing_token()))
        }
        Some(IdempotencyStoreRefusalDetail::SupersededFencingToken(ctx)) => {
            Some(Some(ctx.current_grant()))
        }
        Some(IdempotencyStoreRefusalDetail::LeaseLapsed(ctx)) => {
            Some(Some(ctx.lapsed_fencing_token()))
        }
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
            | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
        )
        | None => None,
    };
    if let Some(active_fencing_token) = lease_conflict_token {
        let split = store_err.split_unconsumed_single_use_inputs();
        let recovered: Vec<SignedIntentProduct> = split
            .recovered_inputs
            .signed_intents
            .into_iter()
            .map(|slot| slot.product)
            .collect();
        return err_with_intents(
            HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                    idempotency_key,
                    active_fencing_token,
                },
            )),
            recovered,
        );
    }
    if store_err.disposition().permits_single_use_recovery() {
        let split = store_err.split_unconsumed_single_use_inputs();
        let recovered: Vec<SignedIntentProduct> = split
            .recovered_inputs
            .signed_intents
            .into_iter()
            .map(|slot| slot.product)
            .collect();
        return err_with_intents(
            HedgedResolutionError::IdempotencyStore(Box::new(split.error_without_inputs)),
            recovered,
        );
    }
    err_empty_inputs(HedgedResolutionError::IdempotencyStore(Box::new(store_err)))
}

pub(super) async fn read_now_unix_millis(
    deps: &GrantAndPrefetchDeps<'_>,
    local_config: &LocalHealthCallConfig,
    stage_key: StageIdempotencyKey,
) -> Result<u64, HedgedResolutionError> {
    let clock_payload = build_clock_payload(
        &local_config.clock_read_params,
        stage_key,
        0_u32,
        ResolutionOperatingMode::DefaultHedged,
    )?;
    let ts_product = read_clock(
        deps.local_deps.clock_deps,
        local_config.clock_read_params,
        clock_payload,
    )
    .map_err(|err| HedgedResolutionError::Clock(Box::new(err)))?;
    let view = ts_product
        .decode_receipt(ts_product.form())
        .map_err(|_| mode_mismatch_err(ResolutionOperatingMode::DefaultHedged))?;
    let millis = match view {
        ClockTimestampView::WallClock { unix_millis } => unix_millis,
        ClockTimestampView::Monotonic { monotonic_millis } => monotonic_millis,
        ClockTimestampView::FreshnessEvaluated {
            evaluated_unix_millis,
            ..
        } => evaluated_unix_millis,
        ClockTimestampView::RetryWindowCompleted {
            completed_monotonic_millis,
            ..
        } => completed_monotonic_millis,
    };
    Ok(millis.max(1_u64))
}

pub(super) async fn check_dead_root_in_resolutions(
    deps: &GrantAndPrefetchDeps<'_>,
    storage_read_params: &StorageCallParams,
    asset_root: CtMerkle512Root,
    stage_key: StageIdempotencyKey,
) -> Result<bool, HedgedResolutionError> {
    let table_schema = StorageTableSchemaForm::Resolutions {
        schema_version: StorageSchemaVersion::V1,
    };
    let (read_params, read_payload) = build_storage_bytes64_read_payload(
        table_schema,
        asset_root.to_bytes(),
        storage_read_params,
        stage_key,
        ResolutionOperatingMode::DefaultHedged,
    )?;
    let out = call_storage(deps.local_deps.storage_deps, read_params, read_payload)
        .await
        .map_err(|err| HedgedResolutionError::Storage(Box::new(err)))?;
    let StorageOutput::Transaction(resp) = out else {
        return Ok(false);
    };
    let decoded = match resp.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: resp.form(),
        expected_request_form: None,
    }) {
        Ok(ok) => ok.view,
        Err(_) => return Ok(false),
    };
    let StorageTransactionResponseView::SnapshotRecords { records } = decoded else {
        return Ok(false);
    };
    for entry in records {
        if let StorageTableRecordView::TransactionalMetadata(meta) = entry.record
            && meta.canonical_data_bytes == b"DEPLOYMENT_DEAD"
        {
            return Ok(true);
        }
    }
    Ok(false)
}
