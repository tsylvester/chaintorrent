//! Local outboard verification via `call_hashing`, lock-free `CiphertextStore` persistence with
//! bounded `wait_clock_retry` retries, capacity snapshot computation, and holding materialization
//! for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use hashing_port::declaration::{HashingInput, HashingStagePlanParams};
use hashing_port::port::HashingInvocationEnvelope;
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, DecodeMerkleVerifiedSliceParams,
};
use protocol_products::swarm_locators::SwarmLocatorProduct;
use seed_host_port::declaration::{
    SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams, SeedHostHoldingKind,
    SeedHostHoldingRecord, SeedHostHoldingRecordConstructorParams, SeedHostOperationKind,
    SeedHostOutputForm, SeedHostPlanParams,
};
use seed_host_port::error::{SeedHostBoundaryError, SeedHostDisposition};
use tracing::Span;

use crate::error::{
    OwnedLocalOutboardIntegrityErrorParams, OwnedOutboardFailureReason, OwnedSeedHostError,
};

use super::inner_ports::encode_ciphertext_index_row;
use super::interface::{
    OwnedCoordinationState, OwnedHoldingBaseline, OwnedPendingPinSpec, OwnedSeedHostAdapter,
};
use super::invoke_admissibility::{encode_root_product, synthesize_emitted_locator};
use super::telemetry::emit_retry_wait;

const RETRY_WAIT_BACKOFF_MILLIS: u64 = 10_u64;
const MAX_TRANSIENT_RETRIES: u32 = 2_u32;

pub(super) struct PersistHoldingParams<'a> {
    pub(super) operation: SeedHostOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) baseline: &'a OwnedHoldingBaseline,
    pub(super) deadline_monotonic_millis: u64,
}

pub(super) fn recompute_capacity_totals(state: &mut OwnedCoordinationState) {
    let mut obligated_bytes = 0_u64;
    let mut voluntary_bytes = 0_u64;
    let mut obligated_count = 0_u64;
    let mut voluntary_count = 0_u64;
    for entry in state.holdings.values() {
        match entry.active.holding_kind {
            SeedHostHoldingKind::Obligated => {
                obligated_bytes = obligated_bytes.saturating_add(entry.active.total_byte_length);
                obligated_count = obligated_count.saturating_add(1_u64);
            }
            SeedHostHoldingKind::Voluntary => {
                voluntary_bytes = voluntary_bytes.saturating_add(entry.active.total_byte_length);
                voluntary_count = voluntary_count.saturating_add(1_u64);
            }
        }
    }
    state.obligated_bytes = obligated_bytes;
    state.voluntary_bytes = voluntary_bytes;
    state.obligated_object_count = obligated_count;
    state.voluntary_object_count = voluntary_count;
}

pub(super) fn build_capacity_snapshot(
    state: &OwnedCoordinationState,
    plan_params: SeedHostPlanParams,
) -> Result<SeedHostCapacitySnapshot, SeedHostBoundaryError> {
    let total_held_bytes = state.obligated_bytes.saturating_add(state.voluntary_bytes);
    SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
        capacity_quota: plan_params.capacity_quota(),
        eviction_policy: plan_params.eviction_policy(),
        voluntary_policy: plan_params.voluntary_policy(),
        obligated_bytes: state.obligated_bytes,
        voluntary_bytes: state.voluntary_bytes,
        total_held_bytes,
        obligated_object_count: state.obligated_object_count,
        voluntary_object_count: state.voluntary_object_count,
    })
    .map_err(SeedHostBoundaryError::Declaration)
}

impl OwnedSeedHostAdapter {
    pub(super) fn materialize_holding_record(
        &self,
        baseline: &OwnedHoldingBaseline,
        plan_params: SeedHostPlanParams,
        expected_output_form: Option<&SeedHostOutputForm>,
    ) -> Result<SeedHostHoldingRecord, SeedHostBoundaryError> {
        let object_root = encode_root_product(
            baseline.object_role,
            baseline.root.scheme_id(),
            plan_params.merkle_codec_kind(),
            baseline.root,
        )?;
        let locators = if let Some(expected_loc_form) =
            expected_output_form.and_then(SeedHostOutputForm::emitted_locator_form)
        {
            let mut aligned: Vec<SwarmLocatorProduct> = baseline
                .locators
                .iter()
                .filter(|loc| loc.form() == expected_loc_form)
                .cloned()
                .collect();
            if aligned.is_empty() {
                aligned.push(synthesize_emitted_locator(
                    &self.digest_secret,
                    expected_loc_form,
                    baseline.object_role,
                    baseline.root,
                    baseline.deployment_id.as_ref(),
                    baseline.parameter_set_digest.as_ref(),
                )?);
            }
            aligned
        } else {
            baseline.locators.clone()
        };
        SeedHostHoldingRecord::try_new(SeedHostHoldingRecordConstructorParams {
            object_role: baseline.object_role,
            object_root,
            deployment_id: baseline.deployment_id.clone(),
            parameter_set_digest: baseline.parameter_set_digest.clone(),
            piece_geometry: baseline.piece_geometry.clone(),
            total_byte_length: baseline.total_byte_length,
            holding_kind: baseline.holding_kind,
            custody_state: baseline.custody_state,
            seeding_directive: baseline.seeding_directive,
            audit_status: baseline.audit_status,
            locators,
        })
        .map_err(SeedHostBoundaryError::Declaration)
    }

    pub(super) fn verify_pin_outboard_and_slices(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        spec: &OwnedPendingPinSpec,
    ) -> Result<(), OwnedSeedHostError> {
        if let Some(outboard) = &spec.outboard
            && let Ok(decoded_ob) = outboard.decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: outboard.form(),
            })
            && decoded_ob.view.root != spec.root
        {
            return Err(OwnedSeedHostError::from_local_outboard_integrity(
                OwnedLocalOutboardIntegrityErrorParams {
                    operation: Some(operation),
                    reason: OwnedOutboardFailureReason::RootDigestMismatch,
                    unconsumed_single_use_ticket: None,
                },
            ));
        }
        let Some(hashing_member) = self
            .declaration_bundle
            .hashing_member_for_scheme(spec.scheme_id)
        else {
            return Ok(());
        };
        for slice in &spec.verified_slices {
            let Ok(decoded) = slice.decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: slice.form(),
            }) else {
                continue;
            };
            if decoded.view.root != spec.root {
                return Err(OwnedSeedHostError::from_local_outboard_integrity(
                    OwnedLocalOutboardIntegrityErrorParams {
                        operation: Some(operation),
                        reason: OwnedOutboardFailureReason::RootDigestMismatch,
                        unconsumed_single_use_ticket: None,
                    },
                ));
            }
            let member_accepts_slice = self
                .inner_deps
                .hashing_deps
                .members
                .get(&hashing_member)
                .is_some_and(|m| {
                    m.declaration
                        .accepted_object_roles()
                        .contains(&slice.form().role())
                        && !decoded.view.proof_bytes.is_empty()
                });
            if member_accepts_slice {
                let target_root_product = match encode_root_product(
                    spec.object_role,
                    spec.scheme_id,
                    slice.form().codec_kind(),
                    spec.root,
                ) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let max_slice_bytes =
                    u32::try_from(decoded.view.slice_bytes.len().max(1)).unwrap_or(u32::MAX);
                let plan_params = HashingStagePlanParams::VerifySliceProof { max_slice_bytes };
                let input = HashingInput::VerifySliceProof {
                    expected_root: target_root_product,
                    candidate_slice: slice.clone(),
                    verification_secret: None,
                };
                let _ = self.invoke_hashing_member(
                    invoke_span,
                    operation,
                    hashing_member,
                    plan_params,
                    stage_key,
                    HashingInvocationEnvelope::Fresh(input),
                )?;
            }
        }
        Ok(())
    }

    pub(super) async fn persist_holding_with_retry(
        &self,
        invoke_span: &Span,
        params: PersistHoldingParams<'_>,
    ) -> Result<(), OwnedSeedHostError> {
        let PersistHoldingParams {
            operation,
            stage_key,
            fencing_token,
            input_fingerprint,
            baseline,
            deadline_monotonic_millis,
        } = params;
        let _row_bytes = encode_ciphertext_index_row(baseline);

        // Content-addressed ciphertext artifacts are immutable under CreateOrIdempotentMatch:
        // write to filesystem-port strictly on PinCustody using deterministic root+length bytes.
        if operation == SeedHostOperationKind::PinCustody {
            let mut immutable_artifact = Vec::with_capacity(72);
            immutable_artifact.extend_from_slice(baseline.root.as_bytes());
            immutable_artifact.extend_from_slice(&baseline.total_byte_length.to_le_bytes());
            let mut fs_attempt = 0_u32;
            loop {
                match self
                    .persist_ciphertext_artifact_fs(
                        invoke_span,
                        operation,
                        stage_key,
                        fencing_token,
                        baseline.root,
                        immutable_artifact.clone(),
                    )
                    .await
                {
                    Ok(()) => break,
                    Err(fs_err)
                        if fs_err.disposition() == SeedHostDisposition::PreEffectFailure
                            && fs_attempt < MAX_TRANSIENT_RETRIES =>
                    {
                        let remaining = self.check_deadline(
                            invoke_span,
                            operation,
                            stage_key,
                            deadline_monotonic_millis,
                            true,
                        )?;
                        if remaining <= RETRY_WAIT_BACKOFF_MILLIS {
                            return Err(fs_err);
                        }
                        emit_retry_wait(invoke_span, "filesystem", RETRY_WAIT_BACKOFF_MILLIS);
                        self.wait_retry_backoff(
                            invoke_span,
                            operation,
                            stage_key,
                            fs_attempt,
                            RETRY_WAIT_BACKOFF_MILLIS,
                        )
                        .await?;
                        fs_attempt = fs_attempt.saturating_add(1_u32);
                    }
                    Err(fs_err) => return Err(fs_err),
                }
            }
        }

        let mut storage_attempt = 0_u32;
        loop {
            match self
                .persist_ciphertext_index_row_storage(
                    invoke_span,
                    operation,
                    stage_key,
                    input_fingerprint,
                    baseline,
                )
                .await
            {
                Ok(()) => break,
                Err(st_err)
                    if st_err.disposition() == SeedHostDisposition::PreEffectFailure
                        && storage_attempt < MAX_TRANSIENT_RETRIES =>
                {
                    let remaining = self.check_deadline(
                        invoke_span,
                        operation,
                        stage_key,
                        deadline_monotonic_millis,
                        true,
                    )?;
                    if remaining <= RETRY_WAIT_BACKOFF_MILLIS {
                        return Err(st_err);
                    }
                    emit_retry_wait(invoke_span, "storage", RETRY_WAIT_BACKOFF_MILLIS);
                    self.wait_retry_backoff(
                        invoke_span,
                        operation,
                        stage_key,
                        storage_attempt,
                        RETRY_WAIT_BACKOFF_MILLIS,
                    )
                    .await?;
                    storage_attempt = storage_attempt.saturating_add(1_u32);
                }
                Err(st_err) => return Err(st_err),
            }
        }
        Ok(())
    }
}
