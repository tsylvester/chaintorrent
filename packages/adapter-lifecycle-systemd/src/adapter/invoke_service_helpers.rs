//! Helper functions for daemon service filesystem staging, strict prerequisites, Merkle root extraction, and provisional metadata decoding for [`super::invoke_mutate_ops`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedSettlementFactKind,
};
use filesystem_port::declaration::{StagingTempKeyDescriptor, StagingTempKeyParams};
use filesystem_port::port::CompensableRollbackMode;
use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleFinalityMode, LifecycleOperationKind,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState, LifecycleTargetKind,
};
use lifecycle_port::error::{LifecycleError, LifecyclePostCustodyDisposition};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleRootParams, MerkleCodecKind, MerkleRootForm, MerkleRootNarrowing,
    MerkleRootProduct, MerkleRootView,
};

use crate::error::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorContext,
    SystemdLifecycleErrorSpec, SystemdLifecycleErrorVerifiedParams, SystemdSupervisorFailure,
    SystemdSupervisorFailureKind, SystemdSupervisorFailureParams, SystemdUnitDiagnosticState,
};

use super::fs_ops::{
    fs_compensate_provisional, fs_finalize_provisional, fs_read_optional, fs_remove_entry,
    fs_write_atomic,
};
use super::interface::SystemdLifecycleAdapter;
use super::invoke_mutate::ConflictObservation;
use super::store_helpers::encode_observed_fact_bytes;

pub(super) struct UnitFsStepParams<'a> {
    pub(super) operation: LifecycleOperationKind,
    pub(super) finality_mode: Option<LifecycleFinalityMode>,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) unit_rel: &'a str,
    pub(super) prov_rel: &'a str,
    pub(super) unit_bytes: Vec<u8>,
}

pub(super) async fn apply_unit_filesystem_step<F>(
    adapter: &SystemdLifecycleAdapter,
    step: UnitFsStepParams<'_>,
    ctx: &F,
) -> Result<(), Box<LifecycleError>>
where
    F: Fn() -> SystemdLifecycleErrorContext,
{
    let UnitFsStepParams {
        operation,
        finality_mode,
        idempotency_key,
        fencing_token,
        unit_rel,
        prov_rel,
        unit_bytes,
    } = step;
    match operation {
        LifecycleOperationKind::InstallService => {
            let is_compensable = finality_mode == Some(LifecycleFinalityMode::Compensable);
            if !is_compensable {
                let _ = fs_remove_entry(adapter, idempotency_key, fencing_token, unit_rel).await;
            }
            let prov_rec = fs_write_atomic(
                adapter,
                idempotency_key,
                fencing_token,
                unit_rel,
                unit_bytes,
                is_compensable,
            )
            .await
            .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
            if let Some(prov) = prov_rec {
                let wide = idempotency_key.into_stage_idempotency_key();
                let prov_json = serde_json::json!({
                    "had_prior_target": prov.had_prior_target,
                    "correlation_id": wide.correlation_id().as_slice(),
                    "stage_identity_digest": wide.stage_identity_digest().as_slice(),
                    "issued_at_unix_millis": wide.issued_at_unix_millis(),
                    "fencing_token": fencing_token.sequence(),
                });
                let _ = fs_remove_entry(adapter, idempotency_key, fencing_token, prov_rel).await;
                let _ = fs_write_atomic(
                    adapter,
                    idempotency_key,
                    fencing_token,
                    prov_rel,
                    prov_json.to_string().into_bytes(),
                    false,
                )
                .await
                .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
            }
        }
        LifecycleOperationKind::FinalizeService => {
            if let Some(prov_bytes) = fs_read_optional(adapter, idempotency_key, prov_rel)
                .await
                .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?
                && let Some((staging_key, _had_prior)) = decode_provisional_meta(&prov_bytes)
            {
                fs_finalize_provisional(
                    adapter,
                    idempotency_key,
                    fencing_token,
                    unit_rel,
                    staging_key,
                )
                .await
                .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
                let _ = fs_remove_entry(adapter, idempotency_key, fencing_token, prov_rel).await;
            }
        }
        LifecycleOperationKind::CompensateService => {
            if let Some(prov_bytes) = fs_read_optional(adapter, idempotency_key, prov_rel)
                .await
                .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?
                && let Some((staging_key, had_prior)) = decode_provisional_meta(&prov_bytes)
            {
                let rollback_mode = if had_prior {
                    CompensableRollbackMode::RestoreProvisionalBackup
                } else {
                    CompensableRollbackMode::RemoveNewlyCreatedTarget
                };
                fs_compensate_provisional(
                    adapter,
                    idempotency_key,
                    fencing_token,
                    unit_rel,
                    staging_key,
                    rollback_mode,
                )
                .await
                .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
                let _ = fs_remove_entry(adapter, idempotency_key, fencing_token, prov_rel).await;
            } else {
                let _ = fs_remove_entry(adapter, idempotency_key, fencing_token, unit_rel).await;
            }
        }
        LifecycleOperationKind::RemoveService => {
            fs_remove_entry(adapter, idempotency_key, fencing_token, unit_rel)
                .await
                .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
        }
        LifecycleOperationKind::EnableService
        | LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::AcquireLock
        | LifecycleOperationKind::ReleaseLock
        | LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InspectService => {}
    }
    Ok(())
}

pub(super) fn check_strict_service_prerequisite(
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    effective_reg: LifecycleServiceRegistrationState,
    effective_runtime: LifecycleServiceRuntimeState,
    observed_token: FencingToken,
    observed_at: u64,
) -> Option<ConflictObservation> {
    match operation {
        LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::EnableService
            if effective_reg == LifecycleServiceRegistrationState::NotInstalled =>
        {
            Some(ConflictObservation {
                fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: encode_observed_fact_bytes(
                    operation,
                    LifecycleTargetKind::DaemonService,
                    LifecycleServiceRegistrationState::NotInstalled.wire_code(),
                    LifecycleServiceRuntimeState::Stopped.wire_code(),
                    observed_token,
                ),
                supervisor_failure: SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::UnitNotFound,
                    optional_unit_state: Some(SystemdUnitDiagnosticState::NotLoaded),
                    optional_exit_code: None,
                }),
            })
        }
        LifecycleOperationKind::FinalizeService
            if effective_reg == LifecycleServiceRegistrationState::NotInstalled =>
        {
            Some(ConflictObservation {
                fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: encode_observed_fact_bytes(
                    operation,
                    LifecycleTargetKind::DaemonService,
                    LifecycleServiceRegistrationState::NotInstalled.wire_code(),
                    LifecycleServiceRuntimeState::Stopped.wire_code(),
                    observed_token,
                ),
                supervisor_failure: SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::UnitNotFound,
                    optional_unit_state: Some(SystemdUnitDiagnosticState::NotLoaded),
                    optional_exit_code: None,
                }),
            })
        }
        LifecycleOperationKind::InstallService
            if finality_mode == Some(LifecycleFinalityMode::Compensable)
                && matches!(
                    effective_reg,
                    LifecycleServiceRegistrationState::InstalledDisabled
                        | LifecycleServiceRegistrationState::InstalledEnabled
                ) =>
        {
            Some(ConflictObservation {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: encode_observed_fact_bytes(
                    operation,
                    LifecycleTargetKind::DaemonService,
                    effective_reg.wire_code(),
                    effective_runtime.wire_code(),
                    observed_token,
                ),
                supervisor_failure: SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::UnitAlreadyExists,
                    optional_unit_state: None,
                    optional_exit_code: None,
                }),
            })
        }
        LifecycleOperationKind::AcquireLock
        | LifecycleOperationKind::ReleaseLock
        | LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InstallService
        | LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::EnableService
        | LifecycleOperationKind::InspectService
        | LifecycleOperationKind::RemoveService
        | LifecycleOperationKind::FinalizeService
        | LifecycleOperationKind::CompensateService => None,
    }
}

pub(super) fn post_custody_fs_err(
    fs_err: Box<filesystem_port::error::FilesystemError>,
    context: SystemdLifecycleErrorContext,
) -> Box<LifecycleError> {
    Box::new(
        SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
            spec: SystemdLifecycleErrorSpec::PostCustody {
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                context,
                cause: SystemdLifecycleErrorCause::Filesystem(fs_err),
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) fn extract_ct_merkle_root(
    product: &MerkleRootProduct,
    codec_kind: MerkleCodecKind,
) -> Result<CtMerkle512Root, LifecycleDeclarationError> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::PlaintextPublic { codec_kind },
        })
        .map_err(LifecycleDeclarationError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => match root.into_narrowing() {
            MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Ok(ct_root),
            MerkleRootNarrowing::Blake3Bao1k(_) => {
                Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                    actual_form: product.form(),
                })
            }
        },
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => {
            Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                actual_form: product.form(),
            })
        }
    }
}

fn decode_provisional_meta(bytes: &[u8]) -> Option<(StagingTempKeyDescriptor, bool)> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let had_prior = val.get("had_prior_target")?.as_bool()?;
    let corr_arr = val.get("correlation_id")?.as_array()?;
    let mut corr = [0_u8; 32];
    if corr_arr.len() != 32 {
        return None;
    }
    for (idx, item) in corr_arr.iter().enumerate() {
        corr[idx] = u8::try_from(item.as_u64()?).ok()?;
    }
    let dig_arr = val.get("stage_identity_digest")?.as_array()?;
    let mut dig = [0_u8; 64];
    if dig_arr.len() != 64 {
        return None;
    }
    for (idx, item) in dig_arr.iter().enumerate() {
        dig[idx] = u8::try_from(item.as_u64()?).ok()?;
    }
    let issued_at = val.get("issued_at_unix_millis")?.as_u64()?;
    let seq = val.get("fencing_token")?.as_u64()?;
    let stage_key = boundary_wrappers::idempotency_primitives::StageIdempotencyKey::try_new(
        boundary_wrappers::idempotency_primitives::StageIdempotencyKeyConstructorParams {
            scope_kind:
                boundary_wrappers::idempotency_primitives::IdempotencyScopeKind::InnerFamilyCall,
            correlation_id: corr,
            stage_identity_digest: dig,
            issued_at_unix_millis: issued_at,
        },
    )
    .ok()?;
    let fencing_token = FencingToken::try_new(
        boundary_wrappers::idempotency_primitives::FencingTokenConstructorParams { sequence: seq },
    )
    .ok()?;
    let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &stage_key,
        fencing_token,
    })
    .ok()?;
    Some((staging_key, had_prior))
}
