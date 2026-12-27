//! Per-stage async helpers for `DefaultHedged` (`PR-03`, `PR-06`, `PR-07`) inside [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
};
use cas_port::call::call_cas;
use cas_port::port::CasOutput;
use chain_port::quorum_view::read_quorum_view;
use clock_port::call::{read_clock, wait_clock_retry};
use custody_port::call::call_custody;
use custody_port::error::{CustodyError, CustodyRefusalDetailKind};
use discovery_port::call::call_discovery;
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::{
    ResolutionPathReason, ResolutionSourceStage, ResolutionStageOutputForm, ResolvedPackageOutput,
    ResolvedPackageOutputConstructorParams,
};
use resolution_stage_port::error::CiphertextSourceStage;
use storage_port::call::call_storage;
use storage_port::declaration::{
    DecodeStorageTransactionResponseParams, StorageTransactionResponseView,
};
use storage_port::port::StorageOutput;
use transport_port::call::call_transport;
use transport_port::error::TransportDisposition;

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::hedged_stages_decrypt::authorize_decrypt_and_commit;
use super::interface::{
    CacheOnlyResolverDeps, HedgedResolverRemoteDeps, LocalResolutionCallConfig,
    RemoteResolutionCallConfig, SourceAttemptOutcome,
};
use super::remote_payloads::{
    build_discovery_payload, build_quorum_view_payload, build_transport_acquire_payload,
};
use super::storage_custody_payloads::{
    build_custody_read_payload, build_storage_local_ciphertext_read_payload,
};
use super::validation::{
    build_cas_serve_payload, build_clock_read_payload, build_clock_wait_payload,
    is_cas_isolation_violation, is_cas_miss,
};

/// Shared immutable context cloned into each concurrent hedged stage future.
#[derive(Clone)]
pub(super) struct HedgedStageContext {
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) target_asset_root: CtMerkle512Root,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) hash_card: Option<DeploymentHashCardProduct>,
    pub(super) release_set: Option<ReleaseCompatibilitySetProduct>,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) ingest_available: bool,
}

pub(super) type StageAttemptReturn = Result<SourceAttemptOutcome, HedgedResolutionError>;

/// Stage 1 (`PR-03`, `PR-06`): local plaintext CAS serve with zero remote or decryption work.
pub(super) async fn attempt_local_plaintext_cas<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    local_config: LocalResolutionCallConfig,
    ctx: HedgedStageContext,
) -> StageAttemptReturn {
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
            let output = ResolvedPackageOutput::try_new(ResolvedPackageOutputConstructorParams {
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
            .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))?;
            Ok(SourceAttemptOutcome::VerifiedPlaintext(output))
        }
        Ok(
            CasOutput::CommitArtifact(_)
            | CasOutput::FinalizeCommit(_)
            | CasOutput::CompensateCommit(_)
            | CasOutput::PinProject(_)
            | CasOutput::UnpinProject(_)
            | CasOutput::EnforceQuotaEviction(_)
            | CasOutput::InspectCachePolicy(_),
        ) => Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: ctx.target_asset_root,
                source_stage: ResolutionSourceStage::LocalPlaintextCas,
            },
        ))),
        Err(cas_err) if is_cas_miss(&cas_err) => Ok(SourceAttemptOutcome::NotHeldOrAbsent {
            asset_known_on_ledger: false,
        }),
        Err(cas_err) if is_cas_isolation_violation(&cas_err) => {
            Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::PlaintextCasIsolationViolation {
                    asset_root: ctx.target_asset_root,
                },
            )))
        }
        Err(cas_err) => Err(HedgedResolutionError::from(cas_err)),
    }
}

/// Stage 2 (`PR-03`, `PR-07`): local ciphertext + held recipient credential gated through `consumption-stage-port`.
pub(super) async fn attempt_local_ciphertext<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    remote_deps: HedgedResolverRemoteDeps<'a>,
    local_config: LocalResolutionCallConfig,
    remote_config: RemoteResolutionCallConfig,
    ctx: HedgedStageContext,
) -> StageAttemptReturn {
    let (read_params, read_payload) = build_storage_local_ciphertext_read_payload(
        ctx.target_asset_root,
        &local_config.storage_dead_root_params,
        ctx.idempotency_key,
    )?;
    let storage_out = call_storage(local_deps.storage_deps, read_params, read_payload)
        .await
        .map_err(HedgedResolutionError::from)?;
    if !storage_snapshot_has_local_ciphertext(&storage_out) {
        return Ok(SourceAttemptOutcome::NotHeldOrAbsent {
            asset_known_on_ledger: true,
        });
    }

    let custody_payload =
        build_custody_read_payload(&remote_config.custody_read_params, ctx.idempotency_key);
    if let Err(custody_err) = call_custody(
        remote_deps.custody_deps,
        remote_config.custody_read_params,
        custody_payload,
    )
    .await
    {
        if is_custody_not_held(&custody_err) {
            return Ok(SourceAttemptOutcome::NotHeldOrAbsent {
                asset_known_on_ledger: true,
            });
        }
        return Err(HedgedResolutionError::from(custody_err));
    }

    authorize_decrypt_and_commit(
        local_deps,
        remote_deps,
        local_config,
        remote_config,
        ctx,
        CiphertextSourceStage::LocalCiphertextHeldCredential,
        ResolutionPathReason::LocalCiphertextAuthorized,
    )
    .await
}

/// Stage 3 (`PR-03`, `PR-07`): swarm ciphertext + held recipient credential gated through `consumption-stage-port`.
pub(super) async fn attempt_swarm_ciphertext<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    remote_deps: HedgedResolverRemoteDeps<'a>,
    local_config: LocalResolutionCallConfig,
    remote_config: RemoteResolutionCallConfig,
    ctx: HedgedStageContext,
) -> StageAttemptReturn {
    let custody_payload =
        build_custody_read_payload(&remote_config.custody_read_params, ctx.idempotency_key);
    if let Err(custody_err) = call_custody(
        remote_deps.custody_deps,
        remote_config.custody_read_params,
        custody_payload,
    )
    .await
    {
        if is_custody_not_held(&custody_err) {
            return Ok(SourceAttemptOutcome::NotHeldOrAbsent {
                asset_known_on_ledger: true,
            });
        }
        return Err(HedgedResolutionError::from(custody_err));
    }

    let discovery_payload = build_discovery_payload(
        ctx.target_asset_root,
        ctx.deployment_id.clone(),
        &remote_config.discovery_params,
        ctx.idempotency_key,
    )?;
    let _ = call_discovery(
        remote_deps.discovery_deps,
        remote_config.discovery_params.clone(),
        discovery_payload,
    )
    .await
    .map_err(HedgedResolutionError::from)?;

    let transport_payload = build_transport_acquire_payload(
        ctx.target_asset_root,
        &remote_config.transport_acquire_params,
        ctx.idempotency_key,
    )?;
    if let Err(transport_err) = call_transport(
        remote_deps.transport_deps,
        remote_config.transport_acquire_params,
        transport_payload,
    )
    .await
    {
        if transport_err.disposition() == TransportDisposition::PreEffectFailure {
            return Ok(SourceAttemptOutcome::UnavailableOrTimedOut);
        }
        return Err(HedgedResolutionError::from(transport_err));
    }

    authorize_decrypt_and_commit(
        local_deps,
        remote_deps,
        local_config,
        remote_config,
        ctx,
        CiphertextSourceStage::SwarmCiphertextHeldCredential,
        ResolutionPathReason::SwarmCiphertextAuthorized,
    )
    .await
}

/// Stage 5 (`PR-03`, `PR-07`): bounded grant-wait fallback admitted strictly during `IngestSource` outage.
pub(super) async fn attempt_bounded_wait_grant<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    remote_deps: HedgedResolverRemoteDeps<'a>,
    local_config: LocalResolutionCallConfig,
    remote_config: RemoteResolutionCallConfig,
    ctx: HedgedStageContext,
) -> StageAttemptReturn {
    if ctx.ingest_available {
        return Ok(SourceAttemptOutcome::UnavailableOrTimedOut);
    }

    let read_clock_payload =
        build_clock_read_payload(&local_config.clock_read_params, ctx.idempotency_key)?;
    let _ = read_clock(
        local_deps.clock_deps,
        local_config.clock_read_params,
        read_clock_payload,
    )
    .map_err(HedgedResolutionError::from)?;

    let wait_clock_payload =
        build_clock_wait_payload(&local_config.clock_wait_params, ctx.idempotency_key, 0_u8)?;
    let _ = wait_clock_retry(
        local_deps.clock_deps,
        local_config.clock_wait_params,
        wait_clock_payload,
    )
    .await
    .map_err(HedgedResolutionError::from)?;

    let quorum_payload = build_quorum_view_payload(
        &remote_config.chain_quorum_params,
        ctx.idempotency_key,
        ctx.input_fingerprint,
    )?;
    let _ = read_quorum_view(
        remote_deps.quorum_view_deps,
        remote_config.chain_quorum_params.clone(),
        quorum_payload,
    )
    .await
    .map_err(HedgedResolutionError::from)?;

    let custody_payload =
        build_custody_read_payload(&remote_config.custody_read_params, ctx.idempotency_key);
    if let Err(custody_err) = call_custody(
        remote_deps.custody_deps,
        remote_config.custody_read_params,
        custody_payload,
    )
    .await
    {
        if is_custody_not_held(&custody_err) {
            return Ok(SourceAttemptOutcome::UnavailableOrTimedOut);
        }
        return Err(HedgedResolutionError::from(custody_err));
    }

    let discovery_payload = build_discovery_payload(
        ctx.target_asset_root,
        ctx.deployment_id.clone(),
        &remote_config.discovery_params,
        ctx.idempotency_key,
    )?;
    let _ = call_discovery(
        remote_deps.discovery_deps,
        remote_config.discovery_params.clone(),
        discovery_payload,
    )
    .await
    .map_err(HedgedResolutionError::from)?;

    let transport_payload = build_transport_acquire_payload(
        ctx.target_asset_root,
        &remote_config.transport_acquire_params,
        ctx.idempotency_key,
    )?;
    if let Err(transport_err) = call_transport(
        remote_deps.transport_deps,
        remote_config.transport_acquire_params,
        transport_payload,
    )
    .await
    {
        if transport_err.disposition() == TransportDisposition::PreEffectFailure {
            return Ok(SourceAttemptOutcome::UnavailableOrTimedOut);
        }
        return Err(HedgedResolutionError::from(transport_err));
    }

    authorize_decrypt_and_commit(
        local_deps,
        remote_deps,
        local_config,
        remote_config,
        ctx,
        CiphertextSourceStage::SwarmCiphertextBoundedWaitGrant,
        ResolutionPathReason::BoundedWaitGrantFulfilledDuringOutage,
    )
    .await
}

fn storage_snapshot_has_local_ciphertext(output: &StorageOutput) -> bool {
    match output {
        StorageOutput::Transaction(product) => {
            let decoded = product.decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: product.form(),
                expected_request_form: None,
            });
            match decoded {
                Ok(success) => match success.view {
                    StorageTransactionResponseView::SnapshotRecords { records } => {
                        !records.is_empty()
                    }
                    StorageTransactionResponseView::CommittedWrite { .. } => true,
                },
                Err(_) => false,
            }
        }
        StorageOutput::Checkpoint(_) => false,
    }
}

fn is_custody_not_held(err: &CustodyError) -> bool {
    match err.refusal_detail_kind() {
        Some(
            CustodyRefusalDetailKind::MissingCustodiedEntitlementEnvelope
            | CustodyRefusalDetailKind::MissingInFlightResumeRecord,
        ) => true,
        Some(
            CustodyRefusalDetailKind::ReceiptFormRefusal
            | CustodyRefusalDetailKind::UnselectedIdentifier
            | CustodyRefusalDetailKind::ReplayedFailure
            | CustodyRefusalDetailKind::LiveLeaseConflict
            | CustodyRefusalDetailKind::KeyPayloadMismatch
            | CustodyRefusalDetailKind::AlreadyClaimedSingleUseOutput
            | CustodyRefusalDetailKind::InvalidExecutionIdempotencyKey
            | CustodyRefusalDetailKind::Declaration
            | CustodyRefusalDetailKind::MemoryOnlySecretPersistenceForbidden
            | CustodyRefusalDetailKind::RoleConfinementViolation
            | CustodyRefusalDetailKind::PairwisePairingMaterialForbidden
            | CustodyRefusalDetailKind::IssuanceParameterSetDigestMismatch
            | CustodyRefusalDetailKind::UpgradeIdentityBindingMismatch
            | CustodyRefusalDetailKind::HeldEnvelopeUpgradeVerificationFailed
            | CustodyRefusalDetailKind::RootRecoveryBindingMismatch,
        )
        | None => false,
    }
}
