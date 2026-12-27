//! Asynchronous fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM entrypoint (`execute_root_restore_fsm`) for [`super`].

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor,
};
use chain_port::quorum_view::read_quorum_view;
use custody_port::call::{CustodyCallParams, CustodyCallPayload, call_custody};
use custody_port::declaration::CustodyRecoveryMode;
use custody_port::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    RecoverRootFromHolderSeedRequest,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::backup_policy::{BackupLifecycleEvent, BackupStatus, transition_backup_status};
use crate::error::{IdentityLifecycleError, RestoreFsmRefusal, RestoreFsmState};
use crate::recovery_bundle::{
    RecoveryBundleProvenanceDeps, RecoveryBundleUnsealDeps, UnsealRecoveryBundleParams,
    VerifyBundleProvenanceParams, parse_and_admit_recovery_bundle_json, unseal_recovery_bundle,
    verify_bundle_provenance_pre_kdf,
};
use crate::settings::RECOVER_ROOT_INLINE_ENVELOPE_CAP;

use super::fsm_helpers::{
    ExplicitRotationCheckParams, QuorumBindingCheckParams, compute_key_commitment,
    decode_pq_commitment_bytes, derive_child_key, derive_principal_for_continuity,
    execute_explicit_rotation_onchain_first, scrub_custody_error, verify_quorum_output_and_binding,
};
use super::fsm_overflow::{
    OverflowBackfillParams, execute_cd04_lazy_archive_fallback, persist_overflow_envelope_chunks,
};
use super::gates::{
    advance_restore_fsm_state, audit_active_device_signers, evaluate_restore_entry_gate,
    verify_local_bundle_continuity,
};
use super::identifiers::{
    RestoreEntryDecision, RestoreOverflowBackfillStatus, RestoreRotationSubmissionOutcome,
};
use super::interface::{
    ActiveSignerAuditParams, LocalContinuityCheckParams, RestoreEntryGateParams, RestoreFsmDeps,
    RestoreFsmFuture, RestoreFsmOutput, RestoreFsmParams, RestoreFsmPayload, RestoreFsmReturn,
};

async fn run_root_restore_fsm(
    deps: RestoreFsmDeps<'_>,
    params: RestoreFsmParams<'_>,
    payload: RestoreFsmPayload,
) -> RestoreFsmReturn {
    let RestoreFsmPayload {
        execution_key,
        raw_bundle_json_bytes,
        unlock_secret,
        presence_confirmation_nonce,
        quorum_payload,
        expected_principal,
        expected_handshake_commitment,
        expected_pq_anchor_commitment,
        derived_principal_input,
        derived_handshake_public_key_bytes,
        derived_pq_anchor_public_key_bytes,
        rotation_submission_payload,
        chain_recovered_envelopes,
        cd04_lazy_fallback_lookup_keys,
    } = payload;

    // S0 -> S1: entry, SI-20 cache-only, Layer-1 Reader, SI-14 health, SI-15 crash-resume, explicit branch, XA-02 presence form.
    let mut state = RestoreFsmState::ProfileEntry;
    state = advance_restore_fsm_state(state, RestoreFsmState::CacheAndHealthGate)
        .map_err(IdentityLifecycleError::RestoreFsm)?;
    state = advance_restore_fsm_state(state, RestoreFsmState::CrashResumeAndRoleGate)
        .map_err(IdentityLifecycleError::RestoreFsm)?;

    let presence_form_ok = matches!(
        presence_confirmation_nonce.form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            ..
        }
    );

    let entry_decision = match evaluate_restore_entry_gate(RestoreEntryGateParams {
        profile_mode: params.profile_mode,
        device_role: params.device_role,
        profile_presence: params.profile_presence,
        explicit_choice: params.explicit_choice,
    }) {
        Ok(decision) => decision,
        Err(err) => {
            drop(unlock_secret);
            return Err(err);
        }
    };

    if entry_decision == RestoreEntryDecision::ResumeInFlightCustody {
        drop(unlock_secret);
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::InvalidStateTransition {
                from_state: RestoreFsmState::CrashResumeAndRoleGate,
                to_state: RestoreFsmState::FreshProfileBranch,
            },
        ));
    }

    if !presence_form_ok {
        drop(unlock_secret);
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::FreshProfileBranchUnselected,
        ));
    }

    state = advance_restore_fsm_state(state, RestoreFsmState::FreshProfileBranch)
        .map_err(IdentityLifecycleError::RestoreFsm)?;
    state = advance_restore_fsm_state(state, RestoreFsmState::LocalContinuityAndPreBinding)
        .map_err(IdentityLifecycleError::RestoreFsm)?;

    // S2: parse & admit `.ctrecovery.json`, optional pre-KDF ML-DSA-87 provenance, unseal, CT-KEY-COMMIT-V1 + AAD + B_freeze continuity.
    let admitted_bundle = match parse_and_admit_recovery_bundle_json(&raw_bundle_json_bytes) {
        Ok(bundle) => bundle,
        Err(refusal) => {
            drop(unlock_secret);
            return Err(IdentityLifecycleError::RecoveryBundle(refusal));
        }
    };

    let provenance_status = match verify_bundle_provenance_pre_kdf(
        &RecoveryBundleProvenanceDeps {
            hashing_deps: deps.hashing,
            signature_deps: deps.signature,
        },
        VerifyBundleProvenanceParams {
            bundle: &admitted_bundle,
            execution_key,
        },
    )
    .await
    {
        Ok(status) => status,
        Err(err) => {
            drop(unlock_secret);
            return Err(err);
        }
    };

    let parent_stage_key = execution_key.into_stage_idempotency_key();
    let unseal_key = match derive_child_key(
        parent_stage_key,
        b"restore-fsm.unseal-bundle.v1",
        RestoreFsmRefusal::LocalContinuityFailed,
    ) {
        Ok(key) => key,
        Err(err) => {
            drop(unlock_secret);
            return Err(err);
        }
    };
    let unseal_result = unseal_recovery_bundle(
        &RecoveryBundleUnsealDeps { kdf_deps: deps.kdf },
        UnsealRecoveryBundleParams {
            bundle: &admitted_bundle,
            unlock_secret: &unlock_secret,
            stage_key: unseal_key,
        },
    );
    drop(unlock_secret);
    let decrypted_secrets = unseal_result?;

    let hs_commit_key = derive_child_key(
        parent_stage_key,
        b"restore-fsm.commit-handshake.v1",
        RestoreFsmRefusal::LocalContinuityFailed,
    )?;
    let derived_handshake_commitment = compute_key_commitment(
        deps.hashing,
        params.hashing_identifier,
        hs_commit_key,
        admitted_bundle.header().signing_scheme(),
        &derived_handshake_public_key_bytes,
    )?;

    let pq_commit_key = derive_child_key(
        parent_stage_key,
        b"restore-fsm.commit-pq-anchor.v1",
        RestoreFsmRefusal::LocalContinuityFailed,
    )?;
    let derived_pq_anchor_commitment = compute_key_commitment(
        deps.hashing,
        params.hashing_identifier,
        pq_commit_key,
        SignatureSchemeId::MlDsa87,
        &derived_pq_anchor_public_key_bytes,
    )?;

    let derive_principal_key = derive_child_key(
        parent_stage_key,
        b"restore-fsm.derive-principal.v1",
        RestoreFsmRefusal::LocalContinuityFailed,
    )?;
    let (derived_principal_form, derived_principal_bytes) = derive_principal_for_continuity(
        deps.chain_forms,
        params.chain_forms_identifier,
        derive_principal_key,
        derived_principal_input,
    )?;

    let continuity = verify_local_bundle_continuity(LocalContinuityCheckParams {
        bundle_header: admitted_bundle.header(),
        target_chain_forms: params.target_chain_forms,
        target_caip2_chain_id: &params.target_caip2_chain_id,
        b_freeze_continuity: params.b_freeze_continuity,
        derived_principal_form,
        derived_principal_bytes: &derived_principal_bytes,
        derived_handshake_commitment: &derived_handshake_commitment,
        derived_pq_anchor_commitment: &derived_pq_anchor_commitment,
    })?;

    // S3-S4: 2-of-3 XA-06 quorum pre-flight via clock-port τ_soft.
    state = advance_restore_fsm_state(state, RestoreFsmState::QuorumPreflight)
        .map_err(IdentityLifecycleError::RestoreFsm)?;

    if params.quorum_params.tau_soft_seconds > params.settings.tau_soft_freshness_seconds() {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::QuorumPreflightHalted,
        ));
    }

    let base_quorum_params_for_cd04 = params.quorum_params.clone();
    let base_quorum_payload_for_cd04 = quorum_payload.clone();

    let quorum_result = read_quorum_view(deps.quorum_view, params.quorum_params, quorum_payload)
        .await
        .map_err(|quorum_err| IdentityLifecycleError::QuorumView(Box::new(quorum_err)))?;

    let agreed_quorum_reference = quorum_result.agreed_reference;

    // S4B / S5: bound account binding check vs unbound pre-binding gate.
    state = advance_restore_fsm_state(state, RestoreFsmState::BindingOrRotation)
        .map_err(IdentityLifecycleError::RestoreFsm)?;

    let (quorum_outcome, bound_account_state) =
        verify_quorum_output_and_binding(QuorumBindingCheckParams {
            verified_output: quorum_result.verified_output,
            agreed_quorum_reference: &agreed_quorum_reference,
            target_chain_forms: params.target_chain_forms,
            binding_status_at_backup: admitted_bundle.header().binding_status_at_backup(),
            high_friction_pre_binding_confirmed: params.high_friction_pre_binding_confirmed,
            derived_principal_form,
            derived_principal_bytes: &derived_principal_bytes,
            derived_handshake_commitment: &derived_handshake_commitment,
            derived_pq_anchor_commitment: &derived_pq_anchor_commitment,
        })?;

    // S5B: PreserveBindings vs on-chain-first ML-DSA-87 ExplicitRotation.
    let rotation_outcome = match params.recovery_mode {
        CustodyRecoveryMode::PreserveBindings => {
            RestoreRotationSubmissionOutcome::NotApplicablePreserveBindings
        }
        CustodyRecoveryMode::ExplicitRotation => {
            let active_onchain_pq = match bound_account_state.as_ref() {
                Some(acct) => match decode_pq_commitment_bytes(acct.pq_key_commitment()) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        drop(decrypted_secrets);
                        return Err(err);
                    }
                },
                None => derived_pq_anchor_commitment,
            };
            let rot_key = match derive_child_key(
                parent_stage_key,
                b"restore-fsm.explicit-rotation.v1",
                RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
            ) {
                Ok(key) => key,
                Err(err) => {
                    drop(decrypted_secrets);
                    return Err(err);
                }
            };
            let receipt =
                match execute_explicit_rotation_onchain_first(ExplicitRotationCheckParams {
                    chain_forms_deps: deps.chain_forms,
                    chain_forms_identifier: params.chain_forms_identifier,
                    submission_deps: deps.submission,
                    stage_key: rot_key,
                    expected_pq_anchor_commitment: &expected_pq_anchor_commitment,
                    active_onchain_pq_commitment: &active_onchain_pq,
                    submission_params: params.submission_params,
                    rotation_submission_payload,
                })
                .await
                {
                    Ok(receipt) => receipt,
                    Err(err) => {
                        drop(decrypted_secrets);
                        return Err(err);
                    }
                };
            RestoreRotationSubmissionOutcome::OnChainRotationSettled(Box::new(receipt))
        }
    };

    // S6-S7: Overflow plan + single-call RecoverRootFromHolderSeed (<= 256) + immediate holder_seed zeroization.
    state = match advance_restore_fsm_state(state, RestoreFsmState::RootSeedRecovery) {
        Ok(next) => next,
        Err(refusal) => {
            drop(decrypted_secrets);
            return Err(IdentityLifecycleError::RestoreFsm(refusal));
        }
    };

    let inline_cap = usize::from(RECOVER_ROOT_INLINE_ENVELOPE_CAP);
    let plan_input_count = if params.defer_overflow_to_cd04_lazy_fallback {
        chain_recovered_envelopes.len().min(inline_cap)
    } else {
        chain_recovered_envelopes.len()
    };
    let overflow_plan = match params
        .settings
        .plan_overflow_envelope_chunks(plan_input_count)
    {
        Ok(plan) => plan,
        Err(_) => {
            drop(decrypted_secrets);
            return Err(IdentityLifecycleError::RestoreFsm(
                RestoreFsmRefusal::OverflowBackfillInterrupted {
                    chunk_index: 0_u16,
                    total_chunks: 0_u16,
                },
            ));
        }
    };

    let mut all_envelopes = chain_recovered_envelopes;
    let split_at = all_envelopes.len().min(inline_cap);
    let overflow_envelopes = all_envelopes.split_off(split_at);
    let inline_envelopes = all_envelopes;

    let recover_call_key = match derive_child_key(
        parent_stage_key,
        b"restore-fsm.recover-root-seed.v1",
        RestoreFsmRefusal::LocalContinuityFailed,
    ) {
        Ok(key) => key,
        Err(err) => {
            drop(decrypted_secrets);
            return Err(err);
        }
    };

    let recover_out = call_custody(
        deps.custody,
        CustodyCallParams {
            identifier: params.custody_identifier,
            plan_params: params.recover_custody_plan_params,
        },
        CustodyCallPayload {
            idempotency_key: recover_call_key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                    RecoverRootFromHolderSeedRequest {
                        recovery_mode: params.recovery_mode,
                        holder_seed: decrypted_secrets.holder_seed,
                        publisher_derivation_seed: decrypted_secrets.publisher_derivation_seed,
                        expected_principal,
                        signing_scheme: admitted_bundle.header().signing_scheme(),
                        expected_handshake_commitment,
                        expected_pq_anchor_commitment,
                        target_envelope_algebras: params.target_envelope_algebras,
                        chain_recovered_envelopes: inline_envelopes,
                    },
                )),
            )),
        },
    )
    .await;

    let custody_recovery_response = match recover_out {
        Ok(CustodyFamilyOutput::RecoverRootFromHolderSeed(resp)) => resp,
        Ok(
            CustodyFamilyOutput::ProvisionRootAuthority(_)
            | CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(_)
            | CustodyFamilyOutput::StoreErasedRzIssuanceSecret(_)
            | CustodyFamilyOutput::PersistEntitlementEnvelope(_)
            | CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(_)
            | CustodyFamilyOutput::FinalizeVerifiedUpgrade(_)
            | CustodyFamilyOutput::PurgeRevokedDeviceCustody(_)
            | CustodyFamilyOutput::ReadCustodiedMaterial(_),
        ) => {
            return Err(IdentityLifecycleError::RestoreFsm(
                RestoreFsmRefusal::LocalContinuityFailed,
            ));
        }
        Err(custody_err) => {
            return Err(scrub_custody_error(custody_err));
        }
    };

    // S8: > 256 overflow backfill via checkpointed PersistEntitlementEnvelope (4_u8) or CD-04 lazy fallback.
    state = advance_restore_fsm_state(state, RestoreFsmState::OverflowBackfill)
        .map_err(IdentityLifecycleError::RestoreFsm)?;

    let (
        overflow_backfill_status,
        persisted_overflow_envelope_count,
        cd04_recovered_envelope_count,
    ) = if params.defer_overflow_to_cd04_lazy_fallback {
        let cd04_count = execute_cd04_lazy_archive_fallback(
            deps.quorum_view,
            &base_quorum_params_for_cd04,
            &base_quorum_payload_for_cd04,
            cd04_lazy_fallback_lookup_keys,
        )
        .await?;
        (
            RestoreOverflowBackfillStatus::DeferredToCd04LazyFallback,
            0_usize,
            cd04_count,
        )
    } else if overflow_envelopes.is_empty() {
        (
            RestoreOverflowBackfillStatus::InlineOnlyComplete,
            0_usize,
            0_usize,
        )
    } else {
        let persisted = persist_overflow_envelope_chunks(OverflowBackfillParams {
            custody_deps: deps.custody,
            idempotency_store_deps: deps.idempotency_store,
            custody_identifier: params.custody_identifier,
            persist_plan_params: params.overflow_persist_plan_params,
            store_params: &params.idempotency_store_params,
            parent_stage_key,
            principal_id_form: derived_principal_form,
            plan: overflow_plan,
            overflow_envelopes,
        })
        .await?;
        (
            RestoreOverflowBackfillStatus::OverflowChunksPersisted,
            persisted,
            0_usize,
        )
    };

    // S9: LC-13 active-signer audit + XA-02 presence-nonce commit + BackupStatus transition.
    let final_state = advance_restore_fsm_state(state, RestoreFsmState::ActiveSignerAudit)
        .map_err(IdentityLifecycleError::RestoreFsm)?;

    let active_signer_audit = if let Some(account_state) = bound_account_state.as_ref() {
        let report = audit_active_device_signers(ActiveSignerAuditParams {
            account_state,
            requested_revocation_commitments: &params.requested_revocation_commitments,
        })?;
        Some(report)
    } else {
        None
    };

    let presence_commit_receipt = presence_confirmation_nonce
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .map_err(|_| {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
        })?;

    let resulting_backup_status = transition_backup_status(
        BackupStatus::Unbacked,
        BackupLifecycleEvent::RestoreCompleted {
            recovery_mode: params.recovery_mode,
        },
    );

    Ok(RestoreFsmOutput {
        final_state,
        provenance_status,
        continuity,
        quorum_outcome,
        agreed_quorum_reference,
        rotation_outcome,
        custody_recovery_response,
        overflow_plan,
        overflow_backfill_status,
        persisted_overflow_envelope_count,
        cd04_recovered_envelope_count,
        active_signer_audit,
        resulting_backup_status,
        presence_commit_receipt,
    })
}

/// Executes the complete fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM above committed `ICustodyPort::invoke` (`IW-05`, `CR-07`, `LC-01`, `LC-13`, `CD-04`, `SI-14`, `SI-15`, `SI-20`, `XA-02`, `XA-03`, `XA-06`, `E-UX-05`, `X33`).
pub fn execute_root_restore_fsm<'a>(
    deps: RestoreFsmDeps<'a>,
    params: RestoreFsmParams<'a>,
    payload: RestoreFsmPayload,
) -> RestoreFsmFuture<'a> {
    Box::pin(run_root_restore_fsm(deps, params, payload))
}
