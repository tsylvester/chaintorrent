//! Lease-fenced `PR-10` / `LC-12` batched free grant-request submission (`enqueue_grant_request_batch`) with `$0.00` `Base` guard, `SignedIntentProduct` custody, and zero-authorization open state.

use std::collections::BTreeSet;

use chain_port::quorum_view::read_quorum_view;
use custody_port::call::call_custody;
use idempotency_store_port::declaration::MAX_SINGLE_USE_CUSTODY_SLOTS;
use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::{
    DurableGrantRequestState, EnqueuedGrantRequestBatchOutput,
    EnqueuedGrantRequestBatchOutputConstructorParams, GrantRequestAssetDisposition,
    MIN_GRANT_REQUEST_BATCH_SIZE, ResolutionOperatingMode, ResolutionStageDeclarationError,
    ResolutionStageInputForm, ResolutionStageOperationKind,
};
use resolution_stage_port::error::{DefaultHedgedOnlyOperation, GrantRequestRefusalReason};
use storage_port::call::call_storage;
use storage_port::declaration::{StorageSchemaVersion, StorageTableSchemaForm};

use crate::declaration::{DeriveOutputFormParams, derive_output_form_for_input};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::grant_batch_helpers::{
    PartitionedBatchEntries, SubmitBatchSpec, check_dead_root_in_resolutions, err_empty_inputs,
    err_with_intents, execute_lease_fenced_submission, read_now_unix_millis,
    validate_signed_intents_batch,
};
use super::interface::{
    EnqueueGrantRequestBatchFuture, EnqueueGrantRequestBatchParams,
    EnqueueGrantRequestBatchPayload, EnqueueGrantRequestBatchReturn, GrantAndPrefetchDeps,
};
use super::payloads_local::{
    StorageMetadataWriteSpec, build_storage_metadata_write_payload, mode_mismatch_err,
};
use super::payloads_remote::{build_custody_read_payload, build_quorum_view_payload};

/// Primary package-private (`pub(crate)`) `EnqueueGrantRequestBatch` entrypoint enforcing `PR-10`, `LC-12`, `SI-20`, and `XA-03`.
pub(crate) fn enqueue_grant_request_batch<'a>(
    deps: &'a GrantAndPrefetchDeps<'a>,
    params: EnqueueGrantRequestBatchParams<'a>,
    payload: EnqueueGrantRequestBatchPayload,
) -> EnqueueGrantRequestBatchFuture<'a> {
    Box::pin(execute_enqueue_grant_request_batch(deps, params, payload))
}

async fn execute_enqueue_grant_request_batch<'a>(
    deps: &'a GrantAndPrefetchDeps<'a>,
    params: EnqueueGrantRequestBatchParams<'a>,
    payload: EnqueueGrantRequestBatchPayload,
) -> EnqueueGrantRequestBatchReturn {
    let EnqueueGrantRequestBatchPayload {
        execution_context,
        input,
    } = payload;
    let signed_intents = input.signed_intents;

    // BRANCH-GRANT-CACHE-ONLY-FORBIDDEN
    if params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly
        || params.plan_parameters.operating_mode() == ResolutionOperatingMode::CacheOnly
    {
        return Err(err_with_intents(
            HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                    forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
                },
            )),
            signed_intents,
        ));
    }

    // BRANCH-GRANT-PLAN-FORM-LEASE-OR-DEPS-INVALID
    if params.plan_parameters.operation_kind()
        != ResolutionStageOperationKind::EnqueueGrantRequestBatch
    {
        return Err(err_with_intents(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                    operation_kind: params.plan_parameters.operation_kind(),
                },
            )),
            signed_intents,
        ));
    }
    let output_form = match derive_output_form_for_input(DeriveOutputFormParams {
        settings: params.settings,
        input_form: input.input_form,
    }) {
        Ok(form) => form,
        Err(decl_err) => {
            return Err(err_with_intents(
                HedgedResolutionError::Declaration(Box::new(decl_err)),
                signed_intents,
            ));
        }
    };
    let Some(caller_fencing_token) = execution_context.fencing_token() else {
        return Err(err_with_intents(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::MissingFencingTokenForReconcilableOperation {
                    operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                },
            )),
            signed_intents,
        ));
    };
    let (Some(remote_deps), Some(remote_config), Some(grant_batch_policy)) = (
        deps.remote_deps,
        params.remote_config,
        params.settings.grant_batch_policy(),
    ) else {
        return Err(err_with_intents(
            mode_mismatch_err(ResolutionOperatingMode::DefaultHedged),
            signed_intents,
        ));
    };
    if !params
        .settings
        .consent_state()
        .automatic_grant_requests_consented()
    {
        return Err(err_with_intents(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::FirstRunDoublingDisclosureRequired,
            )),
            signed_intents,
        ));
    }

    // BRANCH-GRANT-BATCH-BOUNDS-NAMESPACE-OR-RECEIPT-REFUSED
    let max_batch = grant_batch_policy.max_batch_size();
    if input.asset_entries.is_empty() || input.asset_entries.len() > usize::from(max_batch) {
        let actual_size = u16::try_from(input.asset_entries.len()).unwrap_or(u16::MAX);
        return Err(err_with_intents(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds {
                    actual_size,
                    min_size: MIN_GRANT_REQUEST_BATCH_SIZE,
                    max_size: max_batch,
                },
            )),
            signed_intents,
        ));
    }
    if input.caip2_chain_id.namespace() != grant_batch_policy.caip2_namespace() {
        return Err(err_with_intents(
            mode_mismatch_err(ResolutionOperatingMode::DefaultHedged),
            signed_intents,
        ));
    }
    if signed_intents.len() > MAX_SINGLE_USE_CUSTODY_SLOTS {
        let actual_size = u16::try_from(signed_intents.len()).unwrap_or(u16::MAX);
        let max_slots_u16 = u16::try_from(MAX_SINGLE_USE_CUSTODY_SLOTS).unwrap_or(16_u16);
        return Err(err_with_intents(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds {
                    actual_size,
                    min_size: MIN_GRANT_REQUEST_BATCH_SIZE,
                    max_size: max_slots_u16,
                },
            )),
            signed_intents,
        ));
    }
    let ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form,
        signed_intent_form,
        ..
    } = input.input_form
    else {
        return Err(err_with_intents(
            mode_mismatch_err(ResolutionOperatingMode::DefaultHedged),
            signed_intents,
        ));
    };
    if input
        .requester_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_form,
        })
        .is_err()
    {
        return Err(err_with_intents(
            mode_mismatch_err(ResolutionOperatingMode::DefaultHedged),
            signed_intents,
        ));
    }

    let stage_key = execution_context
        .idempotency_key()
        .into_stage_idempotency_key();
    let (validated_intents, first_dedup_key) = validate_signed_intents_batch(
        remote_deps,
        &remote_config,
        signed_intent_form,
        stage_key,
        signed_intents,
    )?;

    // BRANCH-GRANT-BASE-NONZERO-PRICE-GUARD-REFUSED
    for entry in &input.asset_entries {
        if entry.is_priced && entry.disposition == GrantRequestAssetDisposition::EligibleBatchedFree
        {
            return Err(err_with_intents(
                HedgedResolutionError::StageDeclaration(Box::new(
                    ResolutionStageDeclarationError::BaseZeroPriceGuardRequired,
                )),
                validated_intents,
            ));
        }
    }

    let quorum_payload = match build_quorum_view_payload(
        &remote_config.chain_quorum_params,
        stage_key,
        execution_context.input_fingerprint(),
    ) {
        Ok(p) => p,
        Err(err) => return Err(err_with_intents(err, validated_intents)),
    };
    if let Err(qv_err) = read_quorum_view(
        remote_deps.quorum_view_deps,
        remote_config.chain_quorum_params.clone(),
        quorum_payload,
    )
    .await
    {
        return Err(err_with_intents(
            HedgedResolutionError::QuorumView(Box::new(qv_err)),
            validated_intents,
        ));
    }

    let custody_payload = build_custody_read_payload(principal_form, stage_key);
    if let Err(custody_err) = call_custody(
        remote_deps.custody_deps,
        remote_config.custody_read_params,
        custody_payload,
    )
    .await
        && custody_err.disposition() != custody_port::error::CustodyDisposition::PreEffectFailure
    {
        return Err(err_with_intents(
            HedgedResolutionError::Custody(Box::new(custody_err)),
            validated_intents,
        ));
    }

    let mut submitted_asset_roots = BTreeSet::new();
    let mut withdrawn_asset_roots = BTreeSet::new();
    let mut priced_notice_asset_roots = BTreeSet::new();
    let mut explicit_publisher_routed_roots = BTreeSet::new();
    let mut has_queued = false;
    let mut first_non_submitting: Option<(CtMerkle512Root, GrantRequestAssetDisposition)> = None;

    for entry in &input.asset_entries {
        let mut effective_disp = entry.disposition;
        if effective_disp == GrantRequestAssetDisposition::EligibleBatchedFree {
            let dead_marked = match check_dead_root_in_resolutions(
                deps,
                &params.local_config.storage_read_params,
                entry.asset_root,
                stage_key,
            )
            .await
            {
                Ok(flag) => flag,
                Err(err) => return Err(err_with_intents(err, validated_intents)),
            };
            if dead_marked {
                effective_disp = GrantRequestAssetDisposition::WithdrawnDeadDeploymentRoot;
            }
        }
        match effective_disp {
            GrantRequestAssetDisposition::EligibleBatchedFree => {
                let _ = submitted_asset_roots.insert(entry.asset_root);
            }
            GrantRequestAssetDisposition::WithdrawnDeadDeploymentRoot => {
                let _ = withdrawn_asset_roots.insert(entry.asset_root);
                if first_non_submitting.is_none() {
                    first_non_submitting = Some((entry.asset_root, effective_disp));
                }
            }
            GrantRequestAssetDisposition::PricedNoticeOnlyNoTransaction => {
                let _ = priced_notice_asset_roots.insert(entry.asset_root);
                if first_non_submitting.is_none() {
                    first_non_submitting = Some((entry.asset_root, effective_disp));
                }
            }
            GrantRequestAssetDisposition::RoutedExplicitPublisherPolicy => {
                let _ = explicit_publisher_routed_roots.insert(entry.asset_root);
                if first_non_submitting.is_none() {
                    first_non_submitting = Some((entry.asset_root, effective_disp));
                }
            }
            GrantRequestAssetDisposition::QueuedBehindKeyRegistration
            | GrantRequestAssetDisposition::QueuedInfrastructureUnavailable => {
                has_queued = true;
                if first_non_submitting.is_none() {
                    first_non_submitting = Some((entry.asset_root, effective_disp));
                }
            }
            GrantRequestAssetDisposition::SkippedAlreadyHeld
            | GrantRequestAssetDisposition::SkippedAbsentFromLedger => {
                if first_non_submitting.is_none() {
                    first_non_submitting = Some((entry.asset_root, effective_disp));
                }
            }
        }
    }

    let fallback_root = input.asset_entries[0].asset_root;
    let partitioned = PartitionedBatchEntries {
        submitted_asset_roots,
        withdrawn_asset_roots,
        priced_notice_asset_roots,
        explicit_publisher_routed_roots,
        has_queued,
        first_non_submitting,
    };

    // BRANCH-GRANT-NON-SUBMITTING-DISPOSITIONS-ONLY
    if partitioned.submitted_asset_roots.is_empty() {
        if !validated_intents.is_empty() {
            let (asset_root, disp) = partitioned.first_non_submitting.unwrap_or((
                fallback_root,
                GrantRequestAssetDisposition::SkippedAlreadyHeld,
            ));
            let reason = GrantRequestRefusalReason::try_from_asset_disposition(disp)
                .unwrap_or(GrantRequestRefusalReason::SkippedAlreadyHeld);
            return Err(err_with_intents(
                HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::GrantRequestAssetRefused {
                        asset_root,
                        reason,
                    },
                )),
                validated_intents,
            ));
        }
        if partitioned.has_queued {
            let now_ms = match read_now_unix_millis(deps, &params.local_config, stage_key).await {
                Ok(ms) => ms,
                Err(err) => return Err(err_empty_inputs(err)),
            };
            let (write_params, write_payload) =
                match build_storage_metadata_write_payload(StorageMetadataWriteSpec {
                    table_schema: StorageTableSchemaForm::Requests {
                        schema_version: StorageSchemaVersion::V1,
                    },
                    key_bytes: fallback_root.to_bytes(),
                    updated_at_unix_millis: now_ms,
                    canonical_data_bytes: b"GRANT_REQUEST_QUEUED".to_vec(),
                    storage_write_params: &params.local_config.storage_write_params,
                    idempotency_key: stage_key,
                    input_fingerprint: execution_context.input_fingerprint(),
                    fencing_token: None,
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                }) {
                    Ok(pair) => pair,
                    Err(err) => return Err(err_empty_inputs(err)),
                };
            if let Err(st_err) =
                call_storage(deps.local_deps.storage_deps, write_params, write_payload).await
            {
                return Err(err_empty_inputs(HedgedResolutionError::Storage(Box::new(
                    st_err,
                ))));
            }
        }
        let request_state = if partitioned.has_queued {
            DurableGrantRequestState::Queued
        } else if !partitioned.priced_notice_asset_roots.is_empty()
            || !partitioned.explicit_publisher_routed_roots.is_empty()
        {
            DurableGrantRequestState::PolicyRefused
        } else if !partitioned.withdrawn_asset_roots.is_empty() {
            DurableGrantRequestState::WithdrawnByRequester
        } else {
            DurableGrantRequestState::FulfilledSettled
        };
        return EnqueuedGrantRequestBatchOutput::try_new(
            EnqueuedGrantRequestBatchOutputConstructorParams {
                output_form,
                requester_principal: input.requester_principal,
                request_state,
                submitted_asset_roots: partitioned.submitted_asset_roots,
                withdrawn_asset_roots: partitioned.withdrawn_asset_roots,
                priced_notice_asset_roots: partitioned.priced_notice_asset_roots,
                explicit_publisher_routed_roots: partitioned.explicit_publisher_routed_roots,
                commit_receipts: Vec::new(),
            },
        )
        .map_err(|err| err_empty_inputs(HedgedResolutionError::StageDeclaration(Box::new(err))));
    }

    execute_lease_fenced_submission(SubmitBatchSpec {
        deps,
        remote_deps,
        local_config: &params.local_config,
        remote_config,
        execution_context,
        caller_fencing_token,
        stage_key,
        output_form,
        requester_principal: input.requester_principal,
        partitioned,
        fallback_root,
        validated_intents,
        first_dedup_key,
    })
    .await
}
