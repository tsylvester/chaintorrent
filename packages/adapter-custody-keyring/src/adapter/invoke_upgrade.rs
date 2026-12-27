//! `IW-02` / `IW-04` in-place upgrade verification, staging, and finalization handlers for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use custody_port::declaration::{
    CustodyBlobHeader, CustodyOperationKind, CustodyStagePlanParams, DeviceRole,
    RecipientEnvelopeAlgebra,
};
use custody_port::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
    PreCustodyRefusalDetail, UpgradeIdentityComparison,
};
use custody_port::port::{
    CustodyFamilyInput, CustodyFamilyOutput, FinalizeVerifiedUpgradeRequest,
    FinalizeVerifiedUpgradeResponse, VerifyAndStageInPlaceUpgradeRequest,
    VerifyAndStageInPlaceUpgradeResponse,
};
use protocol_products::credential_forms::CredentialProductFormDescriptor;
use zeroize::Zeroizing;

use crate::error::{
    KeyringCustodyCause, KeyringCustodyErrorOutcome, KeyringUpgradeVerificationReason,
};
use crate::settings::KeyringCustodySettingsField;

use super::blob_frame::decode_custody_blob_frame;
use super::inner_calls::{draw_entropy_bytes, empty_unconsumed, wrap_keyring_error};
use super::interface::{
    CloneableCustodyOutput, DecodeCustodyBlobFrameDeps, DecodeCustodyBlobFrameParams,
    KeyringCustodyAdapter, RoleState, SettledCallOutcome, SettledCallRecord, StagedUpgradeState,
};
use super::invoke_validation::{
    BlobHeaderSpec, build_header, canonical_entitlement_key, canonical_interval_key,
    pre_custody_refusal,
};
use super::telemetry::emit_ceiling_reached_event;

fn lock_state(
    adapter: &KeyringCustodyAdapter,
) -> std::sync::MutexGuard<'_, super::interface::AdapterStateInner> {
    match adapter.state.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn verify_upgrade_preconditions(
    adapter: &KeyringCustodyAdapter,
    role: DeviceRole,
    req: &VerifyAndStageInPlaceUpgradeRequest,
) -> Result<(), Box<PreCustodyRefusalDetail>> {
    let src = req.upgrade_form.source_blob_version();
    let dst = req.upgrade_form.target_blob_version();
    let state = lock_state(adapter);
    let Some(bucket) = state.roles.get(&role) else {
        return Err(Box::new(
            PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                source_blob_version: src,
                target_blob_version: dst,
                mismatch: UpgradeIdentityComparison::Principal {
                    expected_principal: req.expected_principal.clone(),
                    derived_principal: req.expected_principal.clone(),
                },
            },
        ));
    };
    let Some(active_principal) = bucket.principal_id.as_ref() else {
        return Err(Box::new(
            PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                source_blob_version: src,
                target_blob_version: dst,
                mismatch: UpgradeIdentityComparison::Principal {
                    expected_principal: req.expected_principal.clone(),
                    derived_principal: req.expected_principal.clone(),
                },
            },
        ));
    };
    if active_principal != &req.expected_principal {
        return Err(Box::new(
            PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                source_blob_version: src,
                target_blob_version: dst,
                mismatch: UpgradeIdentityComparison::Principal {
                    expected_principal: req.expected_principal.clone(),
                    derived_principal: active_principal.clone(),
                },
            },
        ));
    }

    let active_hc = match role {
        DeviceRole::Root => bucket
            .root_handshake_commitment
            .as_ref()
            .or(bucket.device_signer_commitment.as_ref()),
        DeviceRole::Reader => bucket.device_signer_commitment.as_ref(),
    };
    match active_hc {
        Some(derived) if derived == &req.expected_handshake_commitment => {}
        Some(derived) => {
            return Err(Box::new(
                PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                    source_blob_version: src,
                    target_blob_version: dst,
                    mismatch: UpgradeIdentityComparison::HandshakeCommitment {
                        expected_commitment: req.expected_handshake_commitment.clone(),
                        derived_commitment: derived.clone(),
                    },
                },
            ));
        }
        None => {
            return Err(Box::new(
                PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                    source_blob_version: src,
                    target_blob_version: dst,
                    mismatch: UpgradeIdentityComparison::HandshakeCommitment {
                        expected_commitment: req.expected_handshake_commitment.clone(),
                        derived_commitment: req.expected_handshake_commitment.clone(),
                    },
                },
            ));
        }
    }

    if role == DeviceRole::Root
        && let Some(expected_pq) = &req.expected_pq_anchor_commitment
    {
        match &bucket.root_pq_anchor_commitment {
            Some(derived) if derived == expected_pq => {}
            Some(derived) => {
                return Err(Box::new(
                    PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                        source_blob_version: src,
                        target_blob_version: dst,
                        mismatch: UpgradeIdentityComparison::PqAnchorCommitment {
                            expected_commitment: expected_pq.clone(),
                            derived_commitment: derived.clone(),
                        },
                    },
                ));
            }
            None => {
                return Err(Box::new(
                    PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                        source_blob_version: src,
                        target_blob_version: dst,
                        mismatch: UpgradeIdentityComparison::PqAnchorCommitment {
                            expected_commitment: expected_pq.clone(),
                            derived_commitment: expected_pq.clone(),
                        },
                    },
                ));
            }
        }
    }

    for (&alg, expected_pk) in &req.expected_envelope_public_keys {
        match bucket.recipient_envelope_keys.get(&alg) {
            Some(rec) if &rec.public_key == expected_pk => {}
            Some(rec) => {
                return Err(Box::new(
                    PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                        source_blob_version: src,
                        target_blob_version: dst,
                        mismatch: UpgradeIdentityComparison::RecipientEnvelopePublicKey {
                            recipient_algebra: alg,
                            expected_public_key: expected_pk.clone(),
                            derived_public_key: rec.public_key.clone(),
                        },
                    },
                ));
            }
            None => {
                return Err(Box::new(
                    PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                        source_blob_version: src,
                        target_blob_version: dst,
                        mismatch: UpgradeIdentityComparison::RecipientEnvelopePublicKey {
                            recipient_algebra: alg,
                            expected_public_key: expected_pk.clone(),
                            derived_public_key: expected_pk.clone(),
                        },
                    },
                ));
            }
        }
    }

    if !req
        .retained_blob_headers
        .iter()
        .all(|hdr| bucket.active_headers.contains(hdr))
    {
        return Err(Box::new(
            PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                source_blob_version: src,
                target_blob_version: dst,
                mismatch: UpgradeIdentityComparison::Principal {
                    expected_principal: req.expected_principal.clone(),
                    derived_principal: active_principal.clone(),
                },
            },
        ));
    }

    for target in &req.held_envelopes_to_verify {
        let alg = RecipientEnvelopeAlgebra::for_credential_form(target.credential_form);
        let fail_target = || {
            Box::new(
                PreCustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed {
                    source_blob_version: src,
                    target_blob_version: dst,
                    entitlement_id: target.entitlement_id.clone(),
                    interval_index: target.interval_index.clone(),
                    credential_form: target.credential_form,
                    envelope_form: target.envelope.form_descriptor(),
                    transient_credential_form:
                        CredentialProductFormDescriptor::from_credential_form(
                            target.credential_form,
                        ),
                },
            )
        };
        let Some(key_rec) = bucket.recipient_envelope_keys.get(&alg) else {
            return Err(fail_target());
        };
        let decoded = decode_custody_blob_frame(
            &DecodeCustodyBlobFrameDeps {},
            DecodeCustodyBlobFrameParams {
                max_custody_blob_bytes: adapter.settings.max_custody_blob_bytes(),
                expected_device_role: role,
                readable_blob_versions: adapter.settings.readable_blob_versions().clone(),
                expected_record_kind: Some(
                    custody_port::declaration::CustodyRecordKind::RecipientEnvelopeSecret,
                ),
            },
            &key_rec.framed_bytes,
        )
        .map_err(|_| fail_target())?;
        let transient_buf = Zeroizing::new(decoded.ciphertext_bytes().to_vec());
        if transient_buf.is_empty() {
            return Err(fail_target());
        }
        let env_map_key = (
            canonical_entitlement_key(&target.entitlement_id),
            canonical_interval_key(&target.interval_index),
        );
        if let Some(persisted) = bucket.entitlement_envelopes.get(&env_map_key)
            && (persisted.envelope != target.envelope
                || persisted.credential_form != target.credential_form
                || persisted.parameter_set_digest != target.parameter_set_digest)
        {
            return Err(fail_target());
        }
    }

    Ok(())
}

pub(super) async fn handle_verify_and_stage_in_place_upgrade(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: Box<VerifyAndStageInPlaceUpgradeRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::VerifyAndStageInPlaceUpgrade;
    let role = plan.device_role();
    let src = req.upgrade_form.source_blob_version();
    let dst = req.upgrade_form.target_blob_version();

    let max_suites = adapter.settings.max_upgrade_held_envelope_suites();
    if req.upgrade_form.held_envelope_suites().len() > max_suites {
        emit_ceiling_reached_event(
            op,
            KeyringCustodySettingsField::MaxUpgradeHeldEnvelopeSuites,
            max_suites,
        );
        return Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::InPlaceUpgradeVerification,
            CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            Some(key),
            KeyringCustodyCause::UpgradeVerification {
                reason: KeyringUpgradeVerificationReason::SuiteCeilingExceeded,
                source_blob_version: src,
                target_blob_version: dst,
                credential_form: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req)
                    .into_unconsumed_inputs(),
            },
        ));
    }

    let max_envelopes = adapter.settings.max_upgrade_entitlement_envelopes_per_run();
    if req.held_envelopes_to_verify.len() > max_envelopes {
        emit_ceiling_reached_event(
            op,
            KeyringCustodySettingsField::MaxUpgradeEntitlementEnvelopesPerRun,
            max_envelopes,
        );
        return Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::InPlaceUpgradeVerification,
            CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            Some(key),
            KeyringCustodyCause::UpgradeVerification {
                reason: KeyringUpgradeVerificationReason::EnvelopeCeilingExceeded,
                source_blob_version: src,
                target_blob_version: dst,
                credential_form: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req)
                    .into_unconsumed_inputs(),
            },
        ));
    }

    if let Err(detail) = verify_upgrade_preconditions(adapter, role, &req) {
        return Err(pre_custody_refusal(
            op,
            PreCustodyDisposition::ValueRefusal,
            *detail,
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req).into_unconsumed_inputs(),
        ));
    }

    let salt = draw_entropy_bytes(adapter, op, key, 32).await?;
    let next_gen = {
        let state = lock_state(adapter);
        state
            .active_wrapping_key_generation
            .checked_add(1_u64)
            .ok_or_else(|| {
                wrap_keyring_error(
                    op,
                    CustodyFailedCapability::InPlaceUpgradeVerification,
                    CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
                    Some(key),
                    KeyringCustodyCause::UpgradeVerification {
                        reason: KeyringUpgradeVerificationReason::StagedBlobUnverified,
                        source_blob_version: src,
                        target_blob_version: dst,
                        credential_form: None,
                    },
                    KeyringCustodyErrorOutcome::Recoverable {
                        disposition: PreCustodyDisposition::PreEffectFailure,
                        unconsumed_inputs: empty_unconsumed(),
                    },
                )
            })?
    };

    let pform = req.expected_principal.form_descriptor();
    let mut staged_headers = BTreeSet::new();
    let mut replacement_map = BTreeMap::new();
    for &old_hdr in &req.retained_blob_headers {
        let nonce = {
            let mut state = lock_state(adapter);
            let n = state.next_nonce_counter;
            state.next_nonce_counter = n.saturating_add(1_u64);
            n
        };
        let new_hdr = build_header(
            BlobHeaderSpec {
                blob_version: dst,
                plan,
                record_kind: old_hdr.record_kind(),
                derivation_branch: old_hdr.derivation_branch(),
                principal_id_form: pform,
                wrapping_key_generation: next_gen,
                nonce_counter: nonce,
            },
            &salt,
        )?;
        staged_headers.insert(new_hdr);
        replacement_map.insert(old_hdr, new_hdr);
    }

    if let Some(presence_nonce) = req.presence_confirmation_nonce {
        let _ = presence_nonce.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
    }

    let verified_count = u32::try_from(req.held_envelopes_to_verify.len()).unwrap_or(u32::MAX);
    let staged_state = StagedUpgradeState {
        source_blob_version: src,
        target_blob_version: dst,
        principal_id: req.expected_principal.clone(),
        target_generation: next_gen,
        staged_headers: staged_headers.clone(),
        superseded_headers: req.retained_blob_headers,
        replacement_map,
    };
    let response = Box::new(VerifyAndStageInPlaceUpgradeResponse {
        source_blob_version: src,
        target_blob_version: dst,
        device_role: role,
        verified_principal: req.expected_principal,
        verified_handshake_commitment: req.expected_handshake_commitment,
        verified_pq_anchor_commitment: req.expected_pq_anchor_commitment,
        verified_envelope_public_keys: req.expected_envelope_public_keys,
        verified_held_suites: req.upgrade_form.held_envelope_suites().clone(),
        staged_blob_headers: staged_headers,
        verified_held_envelope_count: verified_count,
    });

    {
        let mut state = lock_state(adapter);
        let bucket = state.roles.entry(role).or_insert_with(RoleState::empty);
        bucket.staged_upgrade = Some(staged_state);
        state.settled_calls.insert(
            key,
            SettledCallRecord {
                operation_kind: op,
                fingerprint,
                outcome: SettledCallOutcome::Committed(
                    CloneableCustodyOutput::VerifyAndStageInPlaceUpgrade(response.clone()),
                ),
            },
        );
    }

    Ok(CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(response))
}

fn remap_header(map: &BTreeMap<CustodyBlobHeader, CustodyBlobHeader>, hdr: &mut CustodyBlobHeader) {
    if let Some(&new_hdr) = map.get(hdr) {
        *hdr = new_hdr;
    }
}

pub(super) fn handle_finalize_verified_upgrade(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: FinalizeVerifiedUpgradeRequest,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::FinalizeVerifiedUpgrade;
    let role = plan.device_role();
    let mut state = lock_state(adapter);
    let staged_matches = state
        .roles
        .get(&role)
        .and_then(|b| b.staged_upgrade.as_ref())
        .is_some_and(|staged| {
            staged.source_blob_version == req.source_blob_version
                && staged.target_blob_version == req.target_blob_version
                && staged.principal_id == req.principal_id
                && staged.staged_headers == req.staged_blob_headers
                && staged.superseded_headers == req.superseded_blob_headers
        });
    if !staged_matches {
        drop(state);
        return Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::InPlaceUpgradeVerification,
            CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            Some(key),
            KeyringCustodyCause::UpgradeVerification {
                reason: KeyringUpgradeVerificationReason::StagedBlobUnverified,
                source_blob_version: req.source_blob_version,
                target_blob_version: req.target_blob_version,
                credential_form: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: CustodyFamilyInput::FinalizeVerifiedUpgrade(req)
                    .into_unconsumed_inputs(),
            },
        ));
    }

    if let Some(presence_nonce) = req.presence_confirmation_nonce {
        let _ = presence_nonce.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
    }

    let retired_gen = state.active_wrapping_key_generation;
    let retired_blob_count = u32::try_from(req.superseded_blob_headers.len()).unwrap_or(u32::MAX);
    let response = FinalizeVerifiedUpgradeResponse {
        device_role: role,
        source_blob_version: req.source_blob_version,
        active_blob_version: req.target_blob_version,
        principal_id: req.principal_id,
        active_blob_headers: req.staged_blob_headers,
        retired_blob_count,
        retired_wrapping_key_generation: retired_gen,
    };

    let bucket = state.roles.entry(role).or_insert_with(RoleState::empty);
    if let Some(staged) = bucket.staged_upgrade.take() {
        for old_hdr in &staged.superseded_headers {
            bucket.active_headers.remove(old_hdr);
        }
        for &new_hdr in &staged.staged_headers {
            bucket.active_headers.insert(new_hdr);
        }
        for opt_rec in [
            &mut bucket.holder_seed,
            &mut bucket.root_identity_signing_key,
            &mut bucket.root_pq_anchor_key,
            &mut bucket.publisher_derivation_seed,
            &mut bucket.device_signer_key,
        ] {
            if let Some(rec) = opt_rec.as_mut() {
                remap_header(&staged.replacement_map, &mut rec.header);
            }
        }
        for rec in bucket.recipient_envelope_keys.values_mut() {
            remap_header(&staged.replacement_map, &mut rec.header);
        }
        for rec in bucket.issuance_secrets.values_mut() {
            remap_header(&staged.replacement_map, &mut rec.header);
        }
        for rec in bucket.entitlement_envelopes.values_mut() {
            remap_header(&staged.replacement_map, &mut rec.header);
        }
        state.active_wrapping_key_generation = staged.target_generation;
    }

    state.settled_calls.insert(
        key,
        SettledCallRecord {
            operation_kind: op,
            fingerprint,
            outcome: SettledCallOutcome::Committed(
                CloneableCustodyOutput::FinalizeVerifiedUpgrade(response.clone()),
            ),
        },
    );

    Ok(CustodyFamilyOutput::FinalizeVerifiedUpgrade(response))
}
