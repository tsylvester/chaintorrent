//! Ingest non-blocking serve and `PR-07` authenticated `consumption-stage-port` decryption-and-CAS-commit helpers for [`super::hedged_stages`].

use cas_port::call::call_cas;
use cas_port::port::CasCommitProvenanceInput;
use consumption_stage_port::call::call_consumption_stage;
use consumption_stage_port::declaration::{
    AuthorizationDecisionKind, ConsumptionStageOutput, DecryptedPlaintextOutput,
};
use consumption_stage_port::error::{ConsumptionStageError, ConsumptionStageRefusalDetail};
use hashing_port::call::call_hashing;
use hashing_port::declaration::HashingOutput;
use ingest_port::call::call_ingest;
use ingest_port::declaration::{DecodeUpstreamTarballParams, UpstreamTarballView};
use ingest_port::port::IngestOutput;
use protocol_products::deployment_identity::DeploymentId;
use resolution_stage_port::declaration::{
    ResolutionPathReason, ResolutionSourceStage, ResolvedPackageOutput,
    ResolvedPackageOutputConstructorParams,
};
use resolution_stage_port::error::CiphertextSourceStage;
use storage_port::call::call_storage;

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::Settings;

use super::consumption_payloads::{
    build_consumption_authorize_payload, build_consumption_decrypt_payload,
};
use super::hedged_stages::{HedgedStageContext, StageAttemptReturn};
use super::interface::{
    CacheOnlyResolverDeps, HedgedResolverRemoteDeps, LocalResolutionCallConfig,
    RemoteResolutionCallConfig, SourceAttemptOutcome,
};
use super::storage_custody_payloads::build_storage_mark_dead_root_payload;
use super::validation::{
    build_cas_commit_payload, build_hashing_commit_payload, build_ingest_fetch_payload,
    extract_public_root_from_merkle_root, is_ingest_unavailable,
};

/// Stage 4 (`PR-03`, `PR-08`): non-blocking upstream ingest serve with consent-gated background flags.
pub(super) async fn attempt_ingest_non_blocking<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    settings: &'a Settings,
    local_config: LocalResolutionCallConfig,
    ctx: HedgedStageContext,
    path_reason: ResolutionPathReason,
    marked_deployment_dead: Option<DeploymentId>,
) -> StageAttemptReturn {
    if !ctx.ingest_available {
        return Ok(SourceAttemptOutcome::UnavailableOrTimedOut);
    }
    let ingest_payload = build_ingest_fetch_payload(
        ctx.target_asset_root,
        &local_config.ingest_fetch_params,
        ctx.idempotency_key,
    )?;
    let ingest_output = match call_ingest(
        local_deps.ingest_deps,
        local_config.ingest_fetch_params,
        ingest_payload,
    )
    .await
    {
        Ok(output) => output,
        Err(ingest_err) if is_ingest_unavailable(&ingest_err) => {
            return Ok(SourceAttemptOutcome::UnavailableOrTimedOut);
        }
        Err(ingest_err) => return Err(HedgedResolutionError::from(ingest_err)),
    };

    let tarball_bytes = match ingest_output {
        IngestOutput::VerifiedUpstreamTarball(product) => {
            let decoded = product
                .decode_receipt(DecodeUpstreamTarballParams {
                    accepted_form: product.form_descriptor(),
                })
                .map_err(|_| {
                    HedgedResolutionError::ProtocolRefusal(Box::new(
                        HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                            asset_root: ctx.target_asset_root,
                            source_stage: ResolutionSourceStage::IngestSource,
                        },
                    ))
                })?;
            match decoded {
                UpstreamTarballView::VerifiedTarball(view) => view.tarball_bytes,
                UpstreamTarballView::FetchRequest(_) => {
                    return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                        HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                            asset_root: ctx.target_asset_root,
                            source_stage: ResolutionSourceStage::IngestSource,
                        },
                    )));
                }
            }
        }
        IngestOutput::ValidatedReleaseAttestation(_) | IngestOutput::EscrowProvenanceRecord(_) => {
            return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                    asset_root: ctx.target_asset_root,
                    source_stage: ResolutionSourceStage::IngestSource,
                },
            )));
        }
    };

    let hashing_payload = build_hashing_commit_payload(
        tarball_bytes.clone(),
        &local_config.hashing_commit_params,
        ctx.idempotency_key,
    )?;
    let hashing_output = call_hashing(
        local_deps.hashing_deps,
        local_config.hashing_commit_params.clone(),
        hashing_payload,
    )
    .map_err(HedgedResolutionError::from)?;
    let (computed_root_product, outboard_opt) = match hashing_output {
        HashingOutput::CommitMerkle { root, outboard } => (root, outboard),
        HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => {
            return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                    asset_root: ctx.target_asset_root,
                    source_stage: ResolutionSourceStage::IngestSource,
                },
            )));
        }
    };
    if extract_public_root_from_merkle_root(&computed_root_product) != Some(ctx.target_asset_root) {
        return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: ctx.target_asset_root,
                source_stage: ResolutionSourceStage::IngestSource,
            },
        )));
    }
    let Some(outboard) = outboard_opt else {
        return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: ctx.target_asset_root,
                source_stage: ResolutionSourceStage::IngestSource,
            },
        )));
    };

    let commit_payload = build_cas_commit_payload(
        ctx.target_asset_root,
        outboard,
        tarball_bytes,
        CasCommitProvenanceInput::PublicUpstreamIngest,
        &local_config.cas_commit_params,
        ctx.idempotency_key,
    )?;
    let _ = call_cas(
        local_deps.cas_deps,
        local_config.cas_commit_params,
        commit_payload,
    )
    .await
    .map_err(HedgedResolutionError::from)?;

    let consent = settings.consent_state();
    let output = ResolvedPackageOutput::try_new(ResolvedPackageOutputConstructorParams {
        output_form: ctx.output_form,
        asset_root: ctx.target_asset_root,
        chosen_stage: ResolutionSourceStage::IngestSource,
        path_reason,
        served_without_blocking_background: true,
        decryption_authorized: false,
        marked_deployment_dead,
        background_grant_request_queued: consent.automatic_grant_requests_consented(),
        background_prefetch_queued: consent.ciphertext_prefetch_consented(),
    })
    .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))?;
    Ok(SourceAttemptOutcome::VerifiedPlaintext(output))
}

/// Enforces the mandatory `PR-07` `consumption-stage-port` authorization + decryption gate, marks dead roots via `call_storage`, and commits verified plaintext to CAS.
pub(super) async fn authorize_decrypt_and_commit<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    remote_deps: HedgedResolverRemoteDeps<'a>,
    local_config: LocalResolutionCallConfig,
    remote_config: RemoteResolutionCallConfig,
    ctx: HedgedStageContext,
    source_stage: CiphertextSourceStage,
    path_reason: ResolutionPathReason,
) -> StageAttemptReturn {
    let auth_payload = build_consumption_authorize_payload(
        ctx.target_asset_root,
        ctx.deployment_id.clone(),
        ctx.execution_key,
        ctx.input_fingerprint,
    )?;
    let auth_out = match call_consumption_stage(
        remote_deps.consumption_stage_deps,
        remote_config.consumption_authorize_params.clone(),
        auth_payload,
    )
    .await
    {
        Ok(out) => out,
        Err(cons_err) if is_consumption_auth_refusal(&cons_err) => {
            return Ok(SourceAttemptOutcome::AuthorizationRefused { source_stage });
        }
        Err(cons_err) => return Err(HedgedResolutionError::from(cons_err)),
    };
    let authorized = match auth_out {
        ConsumptionStageOutput::AttemptAuthorization(out) => out
            .results
            .iter()
            .any(|item| item.decision == AuthorizationDecisionKind::Authorized),
        ConsumptionStageOutput::DecryptedPieceGroup(_)
        | ConsumptionStageOutput::IntervalZeroization(_) => false,
    };
    if !authorized {
        return Ok(SourceAttemptOutcome::AuthorizationRefused { source_stage });
    }

    let decrypt_payload = build_consumption_decrypt_payload(
        ctx.target_asset_root,
        ctx.deployment_id,
        ctx.hash_card.clone(),
        ctx.release_set.clone(),
        ctx.execution_key,
        ctx.input_fingerprint,
    )?;
    let decrypt_out = match call_consumption_stage(
        remote_deps.consumption_stage_deps,
        remote_config.consumption_decrypt_params.clone(),
        decrypt_payload,
    )
    .await
    {
        Ok(out) => out,
        Err(cons_err) if is_consumption_auth_refusal(&cons_err) => {
            return Ok(SourceAttemptOutcome::AuthorizationRefused { source_stage });
        }
        Err(cons_err) => return Err(HedgedResolutionError::from(cons_err)),
    };

    let (deployment_id, decrypted_root) = match decrypt_out {
        ConsumptionStageOutput::DecryptedPieceGroup(group_out) => match group_out.plaintext {
            DecryptedPlaintextOutput::VerifiedPublic { plaintext_root, .. } => {
                (group_out.deployment_id, plaintext_root)
            }
            DecryptedPlaintextOutput::VerifiedKeyed { .. }
            | DecryptedPlaintextOutput::UnverifiedAbsent { .. } => {
                return Ok(SourceAttemptOutcome::AuthorizationRefused { source_stage });
            }
        },
        ConsumptionStageOutput::AttemptAuthorization(_)
        | ConsumptionStageOutput::IntervalZeroization(_) => {
            return Ok(SourceAttemptOutcome::AuthorizationRefused { source_stage });
        }
    };

    if decrypted_root != ctx.target_asset_root {
        let dead_payload = build_storage_mark_dead_root_payload(
            deployment_id.clone(),
            &local_config.storage_dead_root_params,
            ctx.idempotency_key,
            ctx.input_fingerprint,
        )?;
        let _ = call_storage(
            local_deps.storage_deps,
            local_config.storage_dead_root_params,
            dead_payload,
        )
        .await
        .map_err(HedgedResolutionError::from)?;
        return Ok(SourceAttemptOutcome::DeadDeploymentRootObserved { deployment_id });
    }

    let hashing_payload = build_hashing_commit_payload(
        b"verified_decrypted_plaintext".to_vec(),
        &local_config.hashing_commit_params,
        ctx.idempotency_key,
    )?;
    let hashing_out = call_hashing(
        local_deps.hashing_deps,
        local_config.hashing_commit_params.clone(),
        hashing_payload,
    )
    .map_err(HedgedResolutionError::from)?;
    let outboard = match hashing_out {
        HashingOutput::CommitMerkle {
            outboard: Some(ob), ..
        } => ob,
        HashingOutput::CommitMerkle { outboard: None, .. }
        | HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => {
            return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                    asset_root: ctx.target_asset_root,
                    source_stage: ciphertext_stage_to_resolution_stage(source_stage),
                },
            )));
        }
    };

    let commit_payload = build_cas_commit_payload(
        ctx.target_asset_root,
        outboard,
        b"verified_decrypted_plaintext".to_vec(),
        CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
            deployment_id,
            reauthorizable_after_eviction: true,
        },
        &local_config.cas_commit_params,
        ctx.idempotency_key,
    )?;
    let _ = call_cas(
        local_deps.cas_deps,
        local_config.cas_commit_params,
        commit_payload,
    )
    .await
    .map_err(HedgedResolutionError::from)?;

    let output = ResolvedPackageOutput::try_new(ResolvedPackageOutputConstructorParams {
        output_form: ctx.output_form,
        asset_root: ctx.target_asset_root,
        chosen_stage: ciphertext_stage_to_resolution_stage(source_stage),
        path_reason,
        served_without_blocking_background: true,
        decryption_authorized: true,
        marked_deployment_dead: None,
        background_grant_request_queued: false,
        background_prefetch_queued: false,
    })
    .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))?;
    Ok(SourceAttemptOutcome::VerifiedPlaintext(output))
}

fn ciphertext_stage_to_resolution_stage(stage: CiphertextSourceStage) -> ResolutionSourceStage {
    match stage {
        CiphertextSourceStage::LocalCiphertextHeldCredential => {
            ResolutionSourceStage::LocalCiphertextHeldCredential
        }
        CiphertextSourceStage::SwarmCiphertextHeldCredential => {
            ResolutionSourceStage::SwarmCiphertextHeldCredential
        }
        CiphertextSourceStage::SwarmCiphertextBoundedWaitGrant => {
            ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant
        }
    }
}

fn is_consumption_auth_refusal(err: &ConsumptionStageError) -> bool {
    matches!(
        err.refusal_detail(),
        Some(
            ConsumptionStageRefusalDetail::AttemptDenied
                | ConsumptionStageRefusalDetail::QuorumViewRejection { .. }
                | ConsumptionStageRefusalDetail::DeviceAuthorizationRejection { .. }
                | ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted { .. }
        )
    )
}
