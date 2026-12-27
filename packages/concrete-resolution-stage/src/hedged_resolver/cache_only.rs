//! Mode-isolated `SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` resolution path with zero compile-time access to chain, swarm, custody, or decryption-stage collaborators.

use cas_port::call::call_cas;
use cas_port::port::{CasCommitProvenanceInput, CasOutput};
use hashing_port::call::call_hashing;
use hashing_port::declaration::HashingOutput;
use ingest_port::call::call_ingest;
use ingest_port::declaration::{DecodeUpstreamTarballParams, UpstreamTarballView};
use ingest_port::port::IngestOutput;
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage, ResolvedPackageOutput,
    ResolvedPackageOutputConstructorParams,
};
use resolution_stage_port::error::{SourceExhaustionReport, SourceExhaustionReportParams};

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::Settings;

use super::interface::{CacheOnlyResolverDeps, LocalResolutionCallConfig, ResolvePackageReturn};
use super::validation::{
    ValidatedResolveContext, build_cas_commit_payload, build_cas_serve_payload,
    build_hashing_commit_payload, build_ingest_fetch_payload, extract_public_root_from_merkle_root,
    is_cas_miss, is_ingest_unavailable,
};

/// Executes `SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` resolution using strictly `CacheOnlyResolverDeps`.
pub(super) async fn execute_cache_only_resolve<'a>(
    local_deps: &'a CacheOnlyResolverDeps<'a>,
    settings: &'a Settings,
    local_config: LocalResolutionCallConfig,
    ctx: ValidatedResolveContext,
    ingest_available: bool,
) -> ResolvePackageReturn {
    let serve_payload = build_cas_serve_payload(
        ctx.target_asset_root,
        &local_config.cas_serve_params,
        ctx.idempotency_key,
    )?;

    match call_cas(
        local_deps.cas_deps,
        local_config.cas_serve_params,
        serve_payload,
    )
    .await
    {
        Ok(CasOutput::ServeHit(hit)) => {
            if hit.served_tarball.validate_receipt().is_err()
                || hit.served_tarball.verified_root != ctx.target_asset_root
            {
                return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                        asset_root: ctx.target_asset_root,
                        source_stage: ResolutionSourceStage::LocalPlaintextCas,
                    },
                )));
            }
            return ResolvedPackageOutput::try_new(ResolvedPackageOutputConstructorParams {
                output_form: ctx.output_form,
                asset_root: ctx.target_asset_root,
                chosen_stage: ResolutionSourceStage::LocalPlaintextCas,
                path_reason: ResolutionPathReason::PlaintextCasHit,
                served_without_blocking_background: true,
                decryption_authorized: false,
                marked_deployment_dead: None,
                background_grant_request_queued: false,
                background_prefetch_queued: false,
            })
            .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)));
        }
        Ok(
            CasOutput::CommitArtifact(_)
            | CasOutput::FinalizeCommit(_)
            | CasOutput::CompensateCommit(_)
            | CasOutput::PinProject(_)
            | CasOutput::UnpinProject(_)
            | CasOutput::EnforceQuotaEviction(_)
            | CasOutput::InspectCachePolicy(_),
        ) => {
            return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                    asset_root: ctx.target_asset_root,
                    source_stage: ResolutionSourceStage::LocalPlaintextCas,
                },
            )));
        }
        Err(cas_err) if is_cas_miss(&cas_err) => {}
        Err(cas_err) => {
            return Err(HedgedResolutionError::from(cas_err));
        }
    }

    if !ingest_available {
        return Err(build_cache_only_exhausted_error(settings));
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
            return Err(build_cache_only_exhausted_error(settings));
        }
        Err(ingest_err) => {
            return Err(HedgedResolutionError::from(ingest_err));
        }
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

    let verified_root = extract_public_root_from_merkle_root(&computed_root_product);
    if verified_root != Some(ctx.target_asset_root) {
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

    ResolvedPackageOutput::try_new(ResolvedPackageOutputConstructorParams {
        output_form: ctx.output_form,
        asset_root: ctx.target_asset_root,
        chosen_stage: ResolutionSourceStage::IngestSource,
        path_reason: ResolutionPathReason::CacheOnlyUpstreamFallback,
        served_without_blocking_background: true,
        decryption_authorized: false,
        marked_deployment_dead: None,
        background_grant_request_queued: false,
        background_prefetch_queued: false,
    })
    .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))
}

fn build_cache_only_exhausted_error(settings: &Settings) -> HedgedResolutionError {
    match SourceExhaustionReport::try_new(SourceExhaustionReportParams {
        operating_mode: ResolutionOperatingMode::CacheOnly,
        last_attempted_stage: ResolutionSourceStage::IngestSource,
        hedge_delay_millis: settings.hedge_delay_millis(),
        bounded_grant_wait_millis: None,
        request_left_pending: false,
        acquisition_running: false,
    }) {
        Ok(report) => HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(report)),
        )),
        Err(err) => HedgedResolutionError::StageErrorValidation(Box::new(err)),
    }
}
