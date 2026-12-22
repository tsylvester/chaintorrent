//! In-place upgrade verification, staging, and finalization handlers for [`super::CustodyPortSubstitute`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::credential_forms::CredentialProductFormDescriptor;

use crate::declaration::{
    CustodyBlobHeader, CustodyInputSlot, CustodyMemberDeclaration, CustodyOperationKind,
    CustodyRecordKind, CustodyStagePlanParams, DeviceRole, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusedSlot,
    PreCustodyDisposition, PreCustodyRefusalDetail, UpgradeIdentityComparison,
};
use crate::port::{
    CustodyFamilyInput, FinalizeVerifiedUpgradeRequest, FinalizeVerifiedUpgradeResponse,
    VerifyAndStageInPlaceUpgradeRequest, VerifyAndStageInPlaceUpgradeResponse,
};

use super::crypto_and_codec::{
    HeaderSlotSpec, decrypt_at_rest, header_params_from_plan, make_blob_header,
};
use super::crypto_derivation::derive_principal_id;
use super::interface::{CustodySubstituteMemberError, CustodySubstituteState};
use super::interface_contract::InternalMutationPrepareReturn;
use super::interface_substitute::{
    PreparedCustodyMutation, PreparedFinalizeUpgradeDelta, PreparedVerifyUpgradeDelta,
    SettledCustodyOutput, StagedUpgradeRecord, SubstituteStateInner,
};
use super::invoke_validation::{
    canonical_entitlement_key, canonical_interval_key, empty_unconsumed, pre_custody_member_error,
    pre_custody_refusal,
};

fn next_nonce(state: &mut SubstituteStateInner) -> u64 {
    let nonce = state.next_cipher_nonce;
    state.next_cipher_nonce = nonce.saturating_add(1_u64);
    nonce
}

fn crypto_failure(
    declaration: &CustodyMemberDeclaration,
    op: CustodyOperationKind,
    err: CustodySubstituteMemberError,
) -> CustodyError {
    pre_custody_member_error(
        declaration.identifier(),
        op,
        PreCustodyDisposition::PreEffectFailure,
        CustodyFailedCapability::WrappingKeyAndUserPresence,
        CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
        err,
        empty_unconsumed(),
    )
}

fn check_upgrade_bindings_and_envelopes(
    wrapping_key: &SecretWrapper,
    state: &SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: &VerifyAndStageInPlaceUpgradeRequest,
) -> Result<(), Box<PreCustodyRefusalDetail>> {
    let role = plan.device_role();
    let src = req.upgrade_form.source_blob_version();
    let dst = req.upgrade_form.target_blob_version();

    if state.active_state == CustodySubstituteState::UpgradeIdentityMismatch {
        let derived_principal = derive_principal_id(
            wrapping_key,
            req.expected_principal.form_descriptor(),
            b"simulated-mismatch-principal",
        )
        .unwrap_or_else(|_| req.expected_principal.clone());
        return Err(Box::new(
            PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                source_blob_version: src,
                target_blob_version: dst,
                mismatch: UpgradeIdentityComparison::Principal {
                    expected_principal: req.expected_principal.clone(),
                    derived_principal,
                },
            },
        ));
    }

    if state.active_state == CustodySubstituteState::HeldEnvelopeDecryptionFailed
        && let Some(first_target) = req.held_envelopes_to_verify.first()
    {
        return Err(Box::new(
            PreCustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed {
                source_blob_version: src,
                target_blob_version: dst,
                entitlement_id: first_target.entitlement_id.clone(),
                interval_index: first_target.interval_index.clone(),
                credential_form: first_target.credential_form,
                envelope_form: first_target.envelope.form_descriptor(),
                transient_credential_form: CredentialProductFormDescriptor::from_credential_form(
                    first_target.credential_form,
                ),
            },
        ));
    }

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
            Some(blob) if &blob.public_key == expected_pk => {}
            Some(blob) => {
                return Err(Box::new(
                    PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                        source_blob_version: src,
                        target_blob_version: dst,
                        mismatch: UpgradeIdentityComparison::RecipientEnvelopePublicKey {
                            recipient_algebra: alg,
                            expected_public_key: expected_pk.clone(),
                            derived_public_key: blob.public_key.clone(),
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
        let Some(key_blob) = bucket.recipient_envelope_keys.get(&alg) else {
            return Err(fail_target());
        };
        let mut decrypted_key = decrypt_at_rest(
            wrapping_key,
            CustodyRecordKind::RecipientEnvelopeSecret,
            key_blob.nonce_counter,
            &key_blob.ciphertext_and_tag,
        )
        .map_err(|_| fail_target())?;
        decrypted_key.fill(0_u8);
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

pub(super) fn prepare_verify_upgrade(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &mut SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: Box<VerifyAndStageInPlaceUpgradeRequest>,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::VerifyAndStageInPlaceUpgrade;
    if let Err(detail) = check_upgrade_bindings_and_envelopes(wrapping_key, state, plan, &req) {
        return Err(pre_custody_refusal(
            declaration.identifier(),
            op,
            PreCustodyDisposition::ValueRefusal,
            *detail,
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req).into_unconsumed_inputs(),
        ));
    }

    let Some(next_gen) = state.active_wrapping_key_generation.checked_add(1_u64) else {
        return Err(pre_custody_member_error(
            declaration.identifier(),
            op,
            PreCustodyDisposition::PreEffectFailure,
            CustodyFailedCapability::InPlaceUpgradeVerification,
            CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            CustodySubstituteMemberError::KeyGenerationOverflow {
                last_generation: state.active_wrapping_key_generation,
            },
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req).into_unconsumed_inputs(),
        ));
    };

    let target_version = req.upgrade_form.target_blob_version();
    let pform = req.expected_principal.form_descriptor();
    let mut staged_headers = BTreeSet::new();
    let mut replacement_map = BTreeMap::new();
    for &old_hdr in &req.retained_blob_headers {
        let nonce = next_nonce(state);
        let new_hdr = make_blob_header(
            wrapping_key,
            header_params_from_plan(
                declaration.identifier(),
                target_version,
                plan,
                HeaderSlotSpec {
                    record_kind: old_hdr.record_kind(),
                    derivation_branch: old_hdr.derivation_branch(),
                    principal_id_form: pform,
                    generation: next_gen,
                    nonce,
                },
            ),
        )
        .map_err(|e| crypto_failure(declaration, op, e))?;
        staged_headers.insert(new_hdr);
        replacement_map.insert(old_hdr, new_hdr);
    }

    if let Some(presence_nonce) = req.presence_confirmation_nonce {
        let _ = presence_nonce
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .map_err(|_| {
                crypto_failure(
                    declaration,
                    op,
                    CustodySubstituteMemberError::CipherIntegrityCorrupted {
                        record_kind: CustodyRecordKind::HolderSeed,
                    },
                )
            })?;
    }

    let verified_count = u32::try_from(req.held_envelopes_to_verify.len()).unwrap_or(u32::MAX);
    let staged_upgrade = StagedUpgradeRecord {
        source_blob_version: req.upgrade_form.source_blob_version(),
        target_blob_version: target_version,
        principal_id: req.expected_principal.clone(),
        target_generation: next_gen,
        staged_headers: staged_headers.clone(),
        superseded_headers: req.retained_blob_headers,
        replacement_map,
    };
    let response = Box::new(VerifyAndStageInPlaceUpgradeResponse {
        source_blob_version: req.upgrade_form.source_blob_version(),
        target_blob_version: target_version,
        device_role: plan.device_role(),
        verified_principal: req.expected_principal,
        verified_handshake_commitment: req.expected_handshake_commitment,
        verified_pq_anchor_commitment: req.expected_pq_anchor_commitment,
        verified_envelope_public_keys: req.expected_envelope_public_keys,
        verified_held_suites: req.upgrade_form.held_envelope_suites().clone(),
        staged_blob_headers: staged_headers,
        verified_held_envelope_count: verified_count,
    });
    Ok(PreparedCustodyMutation::VerifyAndStageInPlaceUpgrade(
        Box::new(PreparedVerifyUpgradeDelta {
            device_role: plan.device_role(),
            staged_upgrade,
            response,
        }),
    ))
}

pub(super) fn apply_verify_upgrade(
    state: &mut SubstituteStateInner,
    delta: PreparedVerifyUpgradeDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(delta.device_role).or_default();
    bucket.staged_upgrade = Some(delta.staged_upgrade);
    SettledCustodyOutput::VerifyAndStageInPlaceUpgrade(delta.response)
}

pub(super) fn prepare_finalize_upgrade(
    declaration: &CustodyMemberDeclaration,
    state: &SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: FinalizeVerifiedUpgradeRequest,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::FinalizeVerifiedUpgrade;
    let role = plan.device_role();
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
        return Err(pre_custody_refusal(
            declaration.identifier(),
            op,
            PreCustodyDisposition::ValueRefusal,
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                operation_kind: op,
            },
            CustodyFamilyInput::FinalizeVerifiedUpgrade(req).into_unconsumed_inputs(),
        ));
    }

    let Some(_next_gen) = state.active_wrapping_key_generation.checked_add(1_u64) else {
        return Err(pre_custody_member_error(
            declaration.identifier(),
            op,
            PreCustodyDisposition::PreEffectFailure,
            CustodyFailedCapability::InPlaceUpgradeVerification,
            CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            CustodySubstituteMemberError::KeyGenerationOverflow {
                last_generation: state.active_wrapping_key_generation,
            },
            CustodyFamilyInput::FinalizeVerifiedUpgrade(req).into_unconsumed_inputs(),
        ));
    };

    if let Some(presence_nonce) = req.presence_confirmation_nonce {
        let _ = presence_nonce
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .map_err(|_| {
                crypto_failure(
                    declaration,
                    op,
                    CustodySubstituteMemberError::CipherIntegrityCorrupted {
                        record_kind: CustodyRecordKind::HolderSeed,
                    },
                )
            })?;
    }

    let retired_blob_count = u32::try_from(req.superseded_blob_headers.len()).unwrap_or(u32::MAX);
    let response = FinalizeVerifiedUpgradeResponse {
        device_role: role,
        source_blob_version: req.source_blob_version,
        active_blob_version: req.target_blob_version,
        principal_id: req.principal_id,
        active_blob_headers: req.staged_blob_headers,
        retired_blob_count,
        retired_wrapping_key_generation: state.active_wrapping_key_generation,
    };
    Ok(PreparedCustodyMutation::FinalizeVerifiedUpgrade(Box::new(
        PreparedFinalizeUpgradeDelta {
            device_role: role,
            response,
        },
    )))
}

fn remap_header(map: &BTreeMap<CustodyBlobHeader, CustodyBlobHeader>, hdr: &mut CustodyBlobHeader) {
    if let Some(&new_hdr) = map.get(hdr) {
        *hdr = new_hdr;
    }
}

pub(super) fn apply_finalize_upgrade(
    state: &mut SubstituteStateInner,
    delta: PreparedFinalizeUpgradeDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(delta.device_role).or_default();
    if let Some(staged) = bucket.staged_upgrade.take() {
        for old_hdr in &staged.superseded_headers {
            bucket.active_headers.remove(old_hdr);
        }
        for &new_hdr in &staged.staged_headers {
            bucket.active_headers.insert(new_hdr);
        }
        for opt_blob in [
            &mut bucket.holder_seed,
            &mut bucket.root_identity_signing_key,
            &mut bucket.root_pq_anchor_key,
            &mut bucket.publisher_derivation_seed,
            &mut bucket.device_signer_key,
        ] {
            if let Some(blob) = opt_blob.as_mut() {
                remap_header(&staged.replacement_map, &mut blob.header);
            }
        }
        for env_key in bucket.recipient_envelope_keys.values_mut() {
            remap_header(&staged.replacement_map, &mut env_key.header);
        }
        for iss in bucket.issuance_secrets.values_mut() {
            remap_header(&staged.replacement_map, &mut iss.header);
        }
        for env in bucket.entitlement_envelopes.values_mut() {
            remap_header(&staged.replacement_map, &mut env.header);
        }
        state.active_wrapping_key_generation = staged.target_generation;
        state.retired_wrapping_key_count = state.retired_wrapping_key_count.saturating_add(1_u32);
        state.erased_secret_buffer_count = state.erased_secret_buffer_count.saturating_add(1_u32);
    }
    SettledCustodyOutput::FinalizeVerifiedUpgrade(delta.response)
}
