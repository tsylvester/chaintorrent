//! Upgrade, finalize, recovery, and purge handlers for [`super::test_stateful_port::StrictStatefulTestCustodyPort`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyProduct;

use crate::declaration::{
    CustodyDerivationBranch, CustodyInputSlot, CustodyOperationKind, CustodyRecordKind,
    CustodyRecoveryMode, CustodyStagePlanParams, DeviceRole, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyError, CustodyRefusedSlot, PreCustodyRefusalDetail, UpgradeIdentityComparison,
};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, FinalizeVerifiedUpgradeRequest,
    FinalizeVerifiedUpgradeResponse, PurgeRevokedDeviceCustodyRequest,
    PurgeRevokedDeviceCustodyResponse, RecoverRootFromHolderSeedRequest,
    VerifyAndStageInPlaceUpgradeRequest, VerifyAndStageInPlaceUpgradeResponse,
};

use super::test_stateful_port::{
    RoleCustodySlot, StatefulInner, make_root_headers, next_unique_header, value_refusal,
};
use super::test_support_port::TestPortMode;
use super::test_support_port_responses::build_conforming_fresh_output;

pub(super) fn handle_verify_upgrade(
    inner: &mut StatefulInner,
    plan: CustodyStagePlanParams,
    req: Box<VerifyAndStageInPlaceUpgradeRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::VerifyAndStageInPlaceUpgrade;
    let role = plan.device_role();
    let active_ok = {
        let slot = inner.roles.entry(role).or_default();
        let active_hc = match role {
            DeviceRole::Root => slot.root_handshake_commitment.as_ref(),
            DeviceRole::Reader => slot.device_signer_commitment.as_ref(),
        };
        let active_pq = match role {
            DeviceRole::Root => slot.root_pq_anchor_commitment.as_ref(),
            DeviceRole::Reader => None,
        };
        let active_pks: BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct> = slot
            .recipient_envelope_keys
            .iter()
            .map(|(&a, e)| (a, e.public_key.clone()))
            .collect();
        let headers_active = req
            .retained_blob_headers
            .iter()
            .all(|h| slot.active_headers.contains(h));
        slot.principal_id.as_ref() == Some(&req.expected_principal)
            && active_hc == Some(&req.expected_handshake_commitment)
            && active_pq == req.expected_pq_anchor_commitment.as_ref()
            && active_pks == req.expected_envelope_public_keys
            && headers_active
    };
    if !active_ok {
        let expected_principal = req.expected_principal.clone();
        let source_blob_version = req.upgrade_form.source_blob_version();
        let target_blob_version = req.upgrade_form.target_blob_version();
        return Err(value_refusal(
            op,
            PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                source_blob_version,
                target_blob_version,
                mismatch: UpgradeIdentityComparison::Principal {
                    expected_principal: expected_principal.clone(),
                    derived_principal: expected_principal,
                },
            },
            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req).into_unconsumed_inputs(),
        ));
    }
    let next_gen = inner
        .roles
        .entry(role)
        .or_default()
        .current_gen()
        .saturating_add(1_u64);
    let retained = req.retained_blob_headers.clone();
    let pform = req.expected_principal.form_descriptor();
    let mut staged = BTreeSet::new();
    for hdr in &retained {
        staged.insert(next_unique_header(
            inner,
            plan,
            hdr.record_kind(),
            hdr.derivation_branch(),
            pform,
            next_gen,
        ));
    }
    let slot = inner.roles.entry(role).or_default();
    slot.staged_headers = staged.clone();
    slot.staged_superseded = retained;
    let verified_count = u32::try_from(req.held_envelopes_to_verify.len()).unwrap_or(u32::MAX);
    Ok(CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
        VerifyAndStageInPlaceUpgradeResponse {
            source_blob_version: req.upgrade_form.source_blob_version(),
            target_blob_version: req.upgrade_form.target_blob_version(),
            device_role: role,
            verified_principal: req.expected_principal,
            verified_handshake_commitment: req.expected_handshake_commitment,
            verified_pq_anchor_commitment: req.expected_pq_anchor_commitment,
            verified_envelope_public_keys: req.expected_envelope_public_keys,
            verified_held_suites: req.upgrade_form.held_envelope_suites().clone(),
            staged_blob_headers: staged,
            verified_held_envelope_count: verified_count,
        },
    )))
}

pub(super) fn handle_finalize_upgrade(
    inner: &mut StatefulInner,
    plan: CustodyStagePlanParams,
    req: FinalizeVerifiedUpgradeRequest,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::FinalizeVerifiedUpgrade;
    let role = plan.device_role();
    let slot = inner.roles.entry(role).or_default();
    let staged_ok = slot.principal_id.as_ref() == Some(&req.principal_id)
        && !slot.staged_headers.is_empty()
        && slot.staged_headers == req.staged_blob_headers
        && slot.staged_superseded == req.superseded_blob_headers;
    if !staged_ok {
        return Err(value_refusal(
            op,
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                operation_kind: op,
            },
            CustodyFamilyInput::FinalizeVerifiedUpgrade(req).into_unconsumed_inputs(),
        ));
    }
    let prev_gen = slot.current_gen();
    slot.generation = prev_gen.saturating_add(1_u64);
    for old_hdr in &req.superseded_blob_headers {
        slot.active_headers.remove(old_hdr);
    }
    for &new_hdr in &req.staged_blob_headers {
        slot.active_headers.insert(new_hdr);
    }
    slot.staged_headers.clear();
    slot.staged_superseded.clear();
    let retired = u32::try_from(req.superseded_blob_headers.len()).unwrap_or(u32::MAX);
    Ok(CustodyFamilyOutput::FinalizeVerifiedUpgrade(
        FinalizeVerifiedUpgradeResponse {
            device_role: role,
            source_blob_version: req.source_blob_version,
            active_blob_version: req.target_blob_version,
            principal_id: req.principal_id,
            active_blob_headers: req.staged_blob_headers,
            retired_blob_count: retired,
            retired_wrapping_key_generation: prev_gen,
        },
    ))
}

pub(super) fn handle_recover_root(
    inner: &mut StatefulInner,
    plan: CustodyStagePlanParams,
    req: Box<RecoverRootFromHolderSeedRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::RecoverRootFromHolderSeed;
    let role = plan.device_role();
    let conflict = {
        let slot = inner.roles.entry(role).or_default();
        req.recovery_mode == CustodyRecoveryMode::PreserveBindings
            && slot.principal_id.is_some()
            && (slot.principal_id.as_ref() != Some(&req.expected_principal)
                || slot.holder_seed_bytes.as_deref() != Some(req.holder_seed.expose_secret_bytes()))
    };
    if conflict {
        let expected_principal = req.expected_principal.clone();
        let actual_principal = inner
            .roles
            .get(&role)
            .and_then(|s| s.principal_id.clone())
            .unwrap_or_else(|| expected_principal.clone());
        return Err(value_refusal(
            op,
            PreCustodyRefusalDetail::RootRecoveryBindingMismatch {
                recovery_mode: req.recovery_mode,
                expected_principal,
                recovered_principal: actual_principal,
                signing_scheme: req.signing_scheme,
                pq_anchor_form: req.expected_pq_anchor_commitment.form_descriptor(),
            },
            CustodyFamilyInput::RecoverRootFromHolderSeed(req).into_unconsumed_inputs(),
        ));
    }
    let holder_seed_bytes = req.holder_seed.expose_secret_bytes().to_vec();
    let pform = req.expected_principal.form_descriptor();
    let has_pub = req.publisher_derivation_seed.is_some();
    let env_count = req.chain_recovered_envelopes.len();
    let current_gen = inner.roles.entry(role).or_default().current_gen();
    let (holder_hdr, id_hdr, pq_hdr, pub_hdr) =
        make_root_headers(inner, plan, pform, has_pub, current_gen);
    let synth = build_conforming_fresh_output(
        plan,
        CustodyFamilyInput::RecoverRootFromHolderSeed(req),
        TestPortMode::Conforming,
    );
    let CustodyFamilyOutput::RecoverRootFromHolderSeed(mut resp) = synth else {
        return Ok(synth);
    };
    resp.holder_seed_header = holder_hdr;
    resp.identity_signing_header = id_hdr;
    resp.pq_anchor_header = pq_hdr;
    resp.publisher_seed_header = pub_hdr;
    let mut updated_keys = BTreeMap::new();
    for (alg, mut entry) in resp.recovered_envelope_keys {
        entry.blob_header = next_unique_header(
            inner,
            plan,
            CustodyRecordKind::RecipientEnvelopeSecret,
            CustodyDerivationBranch::EnvelopeSecrets,
            pform,
            current_gen,
        );
        updated_keys.insert(alg, entry);
    }
    resp.recovered_envelope_keys = updated_keys;
    let mut restored_hdrs = BTreeSet::new();
    for _ in 0..env_count {
        restored_hdrs.insert(next_unique_header(
            inner,
            plan,
            CustodyRecordKind::EntitlementEnvelopeRecord,
            CustodyDerivationBranch::DirectWrap,
            pform,
            current_gen,
        ));
    }
    resp.restored_entitlement_headers = restored_hdrs;

    let slot = inner.roles.entry(role).or_default();
    *slot = RoleCustodySlot::default();
    slot.generation = current_gen;
    slot.principal_id = Some(resp.recovered_principal.clone());
    slot.holder_seed_bytes = Some(holder_seed_bytes);
    slot.root_signing_scheme = Some(resp.signing_scheme);
    slot.root_handshake_commitment = Some(resp.handshake_commitment.clone());
    slot.root_pq_anchor_commitment = Some(resp.pq_anchor_commitment.clone());
    slot.holder_seed_header = Some(holder_hdr);
    slot.identity_signing_header = Some(id_hdr);
    slot.pq_anchor_header = Some(pq_hdr);
    slot.publisher_seed_header = pub_hdr;
    slot.recipient_envelope_keys = resp.recovered_envelope_keys.clone();
    slot.active_headers.insert(holder_hdr);
    slot.active_headers.insert(id_hdr);
    slot.active_headers.insert(pq_hdr);
    if let Some(h) = pub_hdr {
        slot.active_headers.insert(h);
    }
    for entry in resp.recovered_envelope_keys.values() {
        slot.active_headers.insert(entry.blob_header);
    }
    for &h in &resp.restored_entitlement_headers {
        slot.active_headers.insert(h);
    }
    Ok(CustodyFamilyOutput::RecoverRootFromHolderSeed(resp))
}

pub(super) fn handle_purge(
    inner: &mut StatefulInner,
    plan: CustodyStagePlanParams,
    req: PurgeRevokedDeviceCustodyRequest,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::PurgeRevokedDeviceCustody;
    let role = plan.device_role();
    let slot = inner.roles.entry(role).or_default();
    let active_match = slot.principal_id.as_ref() == Some(&req.principal_id)
        && req
            .target_blob_headers
            .iter()
            .all(|h| slot.active_headers.contains(h));
    if !active_match {
        return Err(value_refusal(
            op,
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                operation_kind: op,
            },
            CustodyFamilyInput::PurgeRevokedDeviceCustody(req).into_unconsumed_inputs(),
        ));
    }
    let purged_count = u32::try_from(req.target_blob_headers.len()).unwrap_or(u32::MAX);
    let retired = req.entitlement_scope_filter.is_none();
    if retired {
        let next_gen = slot.current_gen().saturating_add(1_u64);
        *slot = RoleCustodySlot::default();
        slot.generation = next_gen;
    }
    Ok(CustodyFamilyOutput::PurgeRevokedDeviceCustody(
        PurgeRevokedDeviceCustodyResponse {
            device_role: role,
            blob_version: plan.expected_blob_version(),
            principal_id: req.principal_id,
            purged_blob_headers: req.target_blob_headers,
            purged_record_count: purged_count,
            wrapping_key_retired: retired,
        },
    ))
}
