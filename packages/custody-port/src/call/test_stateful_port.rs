//! Strict stateful [`ICustodyPort`] test harness proving `run_custody_producer_contract` and `run_custody_consumer_contract` satisfy stateful lifecycle, header, binding, recovery, purge, and distinct-key invariants.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    build_input_fingerprint,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest,
    PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderConstructorParams, CustodyDerivationBranch,
    CustodyIdentifier, CustodyInputSlot, CustodyOperationKind, CustodyRecordKind,
    CustodyStagePlanParams, DeviceRole, MIN_CUSTODY_KEY_GENERATION, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyRefusedSlot,
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
    PreCustodyDisposition, PreCustodyRefusalDetail,
};
use crate::port::{
    CustodiedMaterialView, CustodyCallFuture, CustodyFamilyInput, CustodyFamilyOutput,
    CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload, CustodyReadQuery,
    ICustodyPort, ProvisionedRecipientEnvelopeKey,
};

use super::test_stateful_port_lifecycle::{
    handle_finalize_upgrade, handle_purge, handle_recover_root, handle_verify_upgrade,
};
use super::test_support_port::{TestPortMode, check_inputs_decodable};
use super::test_support_port_reads::build_conforming_read_output;
use super::test_support_port_responses::build_conforming_fresh_output;

#[derive(Default)]
pub(super) struct RoleCustodySlot {
    pub(super) generation: u64,
    pub(super) principal_id: Option<PrincipalId>,
    pub(super) holder_seed_bytes: Option<Vec<u8>>,
    pub(super) root_handshake_commitment: Option<HandshakeKeyCommitment>,
    pub(super) root_pq_anchor_commitment: Option<PqKeyCommitment>,
    pub(super) root_signing_scheme: Option<SignatureSchemeId>,
    pub(super) holder_seed_header: Option<CustodyBlobHeader>,
    pub(super) identity_signing_header: Option<CustodyBlobHeader>,
    pub(super) pq_anchor_header: Option<CustodyBlobHeader>,
    pub(super) publisher_seed_header: Option<CustodyBlobHeader>,
    pub(super) device_signer_header: Option<CustodyBlobHeader>,
    pub(super) device_signer_commitment: Option<HandshakeKeyCommitment>,
    pub(super) recipient_envelope_keys:
        BTreeMap<RecipientEnvelopeAlgebra, ProvisionedRecipientEnvelopeKey>,
    pub(super) issuance_records: Vec<(DeploymentId, CredentialForm, CustodyBlobHeader)>,
    pub(super) entitlement_records: Vec<(
        EntitlementId,
        IntervalIndex,
        ParameterSetDigest,
        CredentialForm,
        EnvelopeProduct,
        CustodyBlobHeader,
    )>,
    pub(super) active_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) staged_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) staged_superseded: BTreeSet<CustodyBlobHeader>,
}

impl RoleCustodySlot {
    pub(super) fn current_gen(&self) -> u64 {
        self.generation.max(MIN_CUSTODY_KEY_GENERATION)
    }
}

#[derive(Default)]
pub(super) struct StatefulInner {
    pub(super) next_header_nonce: u64,
    pub(super) roles: BTreeMap<DeviceRole, RoleCustodySlot>,
    pub(super) seen_keys: BTreeSet<StageIdempotencyKey>,
    pub(super) history: Vec<(CustodyOperationKind, DeviceRole, StageIdempotencyKey)>,
}

/// Strict stateful [`ICustodyPort`] harness enforcing provisioned reads, active upgrade commitments/headers, staged finalization, fresh-profile `PreserveBindings` recovery, active purge, and strictly distinct idempotency keys.
pub(super) struct StrictStatefulTestCustodyPort {
    inner: Mutex<StatefulInner>,
}

impl StrictStatefulTestCustodyPort {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(StatefulInner::default()),
        }
    }

    pub(super) fn invocation_history(
        &self,
    ) -> Vec<(CustodyOperationKind, DeviceRole, StageIdempotencyKey)> {
        self.inner
            .lock()
            .expect("stateful test port mutex unpoisoned")
            .history
            .clone()
    }
}

pub(super) fn next_unique_header(
    inner: &mut StatefulInner,
    plan: CustodyStagePlanParams,
    record_kind: CustodyRecordKind,
    derivation_branch: CustodyDerivationBranch,
    principal_id_form: PrincipalIdFormDescriptor,
    generation: u64,
) -> CustodyBlobHeader {
    inner.next_header_nonce = inner.next_header_nonce.saturating_add(1_u64);
    let nonce = inner.next_header_nonce;
    let mut wrap_digest = [0x31_u8; BYTES64_IDENTIFIER_BYTES];
    let mut salt_digest = [0x42_u8; BYTES64_IDENTIFIER_BYTES];
    for (idx, b) in nonce.to_be_bytes().into_iter().enumerate() {
        wrap_digest[idx] = if b == 0 { 0x91 } else { b };
        salt_digest[idx] = if b == 0 { 0x82 } else { b ^ 0x55 };
    }
    CustodyBlobHeader::try_new(CustodyBlobHeaderConstructorParams {
        blob_version: plan.expected_blob_version(),
        adapter_identifier: CustodyIdentifier::Keyring,
        device_role: plan.device_role(),
        record_kind,
        wrapping_key_protection: plan.wrapping_key_protection(),
        kdf_profile: plan.kdf_profile(),
        derivation_branch,
        principal_id_form,
        wrapping_key_generation: generation.max(MIN_CUSTODY_KEY_GENERATION),
        derivation_generation: generation.max(MIN_CUSTODY_KEY_GENERATION),
        wrapping_key_reference_digest: wrap_digest,
        derivation_salt_digest: salt_digest,
    })
    .expect("unique stateful test blob header")
}

pub(super) fn make_root_headers(
    inner: &mut StatefulInner,
    plan: CustodyStagePlanParams,
    pform: PrincipalIdFormDescriptor,
    has_pub: bool,
    current_gen: u64,
) -> (
    CustodyBlobHeader,
    CustodyBlobHeader,
    CustodyBlobHeader,
    Option<CustodyBlobHeader>,
) {
    let holder_hdr = next_unique_header(
        inner,
        plan,
        CustodyRecordKind::HolderSeed,
        CustodyDerivationBranch::ControlAuthority,
        pform,
        current_gen,
    );
    let id_hdr = next_unique_header(
        inner,
        plan,
        CustodyRecordKind::RootIdentitySigningKey,
        CustodyDerivationBranch::ControlAuthority,
        pform,
        current_gen,
    );
    let pq_hdr = next_unique_header(
        inner,
        plan,
        CustodyRecordKind::RootPqAnchorKey,
        CustodyDerivationBranch::ControlAuthority,
        pform,
        current_gen,
    );
    let pub_hdr = has_pub.then(|| {
        next_unique_header(
            inner,
            plan,
            CustodyRecordKind::PublisherDerivationSeed,
            CustodyDerivationBranch::PublisherIssuance,
            pform,
            current_gen,
        )
    });
    (holder_hdr, id_hdr, pq_hdr, pub_hdr)
}

pub(super) fn value_refusal(
    op: CustodyOperationKind,
    detail: PreCustodyRefusalDetail,
    unconsumed_inputs: CustodyUnconsumedInputs,
) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(CustodyIdentifier::Keyring),
        operation_kind: Some(op),
        spec: CustodyErrorSpec::PreCustodyRefusal {
            disposition: PreCustodyDisposition::ValueRefusal,
            detail,
            unconsumed_inputs,
        },
    })
}

fn dummy_fingerprint(tag: u8) -> InputFingerprint {
    use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
    build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([tag; BYTES64_IDENTIFIER_BYTES]),
        })),
    })
}

fn empty_unconsumed() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

fn check_read_query_provisioned(
    role: DeviceRole,
    slot: &RoleCustodySlot,
    query: &CustodyReadQuery,
    expected_blob_header: Option<CustodyBlobHeader>,
) -> Result<CustodyBlobHeader, Box<PreCustodyRefusalDetail>> {
    let op = CustodyOperationKind::ReadCustodiedMaterial;
    let missing_slot = || {
        Box::new(PreCustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
            operation_kind: op,
        })
    };
    let stored_header = match query {
        CustodyReadQuery::HolderSeed => slot.holder_seed_header.ok_or_else(missing_slot)?,
        CustodyReadQuery::RootIdentitySigningKey => {
            slot.identity_signing_header.ok_or_else(missing_slot)?
        }
        CustodyReadQuery::RootPqAnchorKey => slot.pq_anchor_header.ok_or_else(missing_slot)?,
        CustodyReadQuery::PublisherDerivationSeed => {
            slot.publisher_seed_header.ok_or_else(missing_slot)?
        }
        CustodyReadQuery::ErasedRzIssuanceSecret {
            deployment_id,
            credential_form,
        } => slot
            .issuance_records
            .iter()
            .rev()
            .find(|(dep, form, _)| dep == deployment_id && form == credential_form)
            .map(|(_, _, hdr)| *hdr)
            .ok_or_else(missing_slot)?,
        CustodyReadQuery::DeviceMlDsa87SignerKey => {
            slot.device_signer_header.ok_or_else(missing_slot)?
        }
        CustodyReadQuery::RecipientEnvelopeSecret { recipient_algebra } => slot
            .recipient_envelope_keys
            .get(recipient_algebra)
            .map(|k| k.blob_header)
            .ok_or_else(missing_slot)?,
        CustodyReadQuery::EntitlementEnvelopeRecord {
            entitlement_id,
            expected_interval,
        } => {
            let rec = slot
                .entitlement_records
                .iter()
                .rev()
                .find(|(ent, _, _, _, _, _)| ent == entitlement_id)
                .ok_or_else(|| {
                    Box::new(
                        PreCustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
                            device_role: role,
                            entitlement_id: entitlement_id.clone(),
                            expected_interval: expected_interval.clone(),
                        },
                    )
                })?;
            if let Some(exp_int) = expected_interval
                && &rec.1 != exp_int
            {
                return Err(Box::new(
                    PreCustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
                        device_role: role,
                        entitlement_id: entitlement_id.clone(),
                        expected_interval: expected_interval.clone(),
                    },
                ));
            }
            rec.5
        }
    };
    if let Some(exp_hdr) = expected_blob_header
        && exp_hdr != stored_header
    {
        return Err(missing_slot());
    }
    Ok(stored_header)
}

impl ICustodyPort for StrictStatefulTestCustodyPort {
    fn invoke<'a>(
        &'a self,
        params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        let plan = params.plan_params;
        let op = plan.operation_kind();
        let role = plan.device_role();
        let key = payload.idempotency_key;

        let result = (|| -> Result<CustodyFamilyOutput, CustodyError> {
            let CustodyInvocationEnvelope::Fresh(boxed_input) = payload.envelope else {
                return Err(value_refusal(
                    op,
                    PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
                    empty_unconsumed(),
                ));
            };
            if let Err(detail) = check_inputs_decodable(&boxed_input, TestPortMode::Conforming) {
                return Err(value_refusal(
                    op,
                    *detail,
                    boxed_input.into_unconsumed_inputs(),
                ));
            }

            let mut inner = self
                .inner
                .lock()
                .expect("stateful test port mutex unpoisoned");

            if !inner.seen_keys.insert(key) {
                return Err(value_refusal(
                    op,
                    PreCustodyRefusalDetail::KeyPayloadMismatch {
                        key: Box::new(key),
                        recorded_fingerprint: dummy_fingerprint(0x11),
                        presented_fingerprint: dummy_fingerprint(0x22),
                    },
                    boxed_input.into_unconsumed_inputs(),
                ));
            }
            inner.history.push((op, role, key));

            match *boxed_input {
                CustodyFamilyInput::ProvisionRootAuthority(req) => {
                    let holder_seed_bytes = req.holder_seed.expose_secret_bytes().to_vec();
                    let pform = req.principal_id_form;
                    let has_pub = req.publisher_derivation_seed.is_some();
                    let current_gen = inner.roles.entry(role).or_default().current_gen();
                    let (holder_hdr, id_hdr, pq_hdr, pub_hdr) =
                        make_root_headers(&mut inner, plan, pform, has_pub, current_gen);
                    let synth = build_conforming_fresh_output(
                        plan,
                        CustodyFamilyInput::ProvisionRootAuthority(req),
                        TestPortMode::Conforming,
                    );
                    let CustodyFamilyOutput::ProvisionRootAuthority(mut resp) = synth else {
                        return Ok(synth);
                    };
                    resp.holder_seed_header = holder_hdr;
                    resp.identity_signing_header = id_hdr;
                    resp.pq_anchor_header = pq_hdr;
                    resp.publisher_seed_header = pub_hdr;

                    let slot = inner.roles.entry(role).or_default();
                    slot.principal_id = Some(resp.principal_id.clone());
                    slot.holder_seed_bytes = Some(holder_seed_bytes);
                    slot.root_signing_scheme = Some(resp.signing_scheme);
                    slot.root_handshake_commitment = Some(resp.handshake_commitment.clone());
                    slot.root_pq_anchor_commitment = Some(resp.pq_anchor_commitment.clone());
                    slot.holder_seed_header = Some(holder_hdr);
                    slot.identity_signing_header = Some(id_hdr);
                    slot.pq_anchor_header = Some(pq_hdr);
                    slot.publisher_seed_header = pub_hdr;
                    slot.active_headers.insert(holder_hdr);
                    slot.active_headers.insert(id_hdr);
                    slot.active_headers.insert(pq_hdr);
                    if let Some(h) = pub_hdr {
                        slot.active_headers.insert(h);
                    }
                    Ok(CustodyFamilyOutput::ProvisionRootAuthority(resp))
                }
                CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
                    let pform = req.principal_id.form_descriptor();
                    let current_gen = inner.roles.entry(role).or_default().current_gen();
                    let dev_hdr = next_unique_header(
                        &mut inner,
                        plan,
                        CustodyRecordKind::DeviceMlDsa87SignerKey,
                        CustodyDerivationBranch::EnvelopeSecrets,
                        pform,
                        current_gen,
                    );
                    let synth = build_conforming_fresh_output(
                        plan,
                        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req),
                        TestPortMode::Conforming,
                    );
                    let CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(mut resp) = synth
                    else {
                        return Ok(synth);
                    };
                    resp.device_signer_header = dev_hdr;
                    let mut updated_keys = BTreeMap::new();
                    for (alg, mut entry) in resp.recipient_envelope_keys {
                        entry.blob_header = next_unique_header(
                            &mut inner,
                            plan,
                            CustodyRecordKind::RecipientEnvelopeSecret,
                            CustodyDerivationBranch::EnvelopeSecrets,
                            pform,
                            current_gen,
                        );
                        updated_keys.insert(alg, entry);
                    }
                    resp.recipient_envelope_keys = updated_keys;

                    let slot = inner.roles.entry(role).or_default();
                    slot.principal_id = Some(resp.principal_id.clone());
                    slot.device_signer_header = Some(dev_hdr);
                    slot.device_signer_commitment = Some(resp.device_signer_commitment.clone());
                    slot.active_headers.insert(dev_hdr);
                    slot.recipient_envelope_keys = resp.recipient_envelope_keys.clone();
                    for entry in resp.recipient_envelope_keys.values() {
                        slot.active_headers.insert(entry.blob_header);
                    }
                    Ok(CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(resp))
                }
                CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
                    let pform = req.principal_id_form;
                    let current_gen = inner.roles.entry(role).or_default().current_gen();
                    let hdr = next_unique_header(
                        &mut inner,
                        plan,
                        CustodyRecordKind::ErasedRzIssuanceSecret,
                        CustodyDerivationBranch::PublisherIssuance,
                        pform,
                        current_gen,
                    );
                    let synth = build_conforming_fresh_output(
                        plan,
                        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req),
                        TestPortMode::Conforming,
                    );
                    let CustodyFamilyOutput::StoreErasedRzIssuanceSecret(mut resp) = synth else {
                        return Ok(synth);
                    };
                    resp.blob_header = hdr;
                    let slot = inner.roles.entry(role).or_default();
                    slot.issuance_records.push((
                        resp.deployment_id.clone(),
                        resp.credential_form,
                        hdr,
                    ));
                    slot.active_headers.insert(hdr);
                    Ok(CustodyFamilyOutput::StoreErasedRzIssuanceSecret(resp))
                }
                CustodyFamilyInput::PersistEntitlementEnvelope(req) => {
                    let pform = req.principal_id_form;
                    let env_clone = req.envelope.clone();
                    let current_gen = inner.roles.entry(role).or_default().current_gen();
                    let hdr = next_unique_header(
                        &mut inner,
                        plan,
                        CustodyRecordKind::EntitlementEnvelopeRecord,
                        CustodyDerivationBranch::DirectWrap,
                        pform,
                        current_gen,
                    );
                    let synth = build_conforming_fresh_output(
                        plan,
                        CustodyFamilyInput::PersistEntitlementEnvelope(req),
                        TestPortMode::Conforming,
                    );
                    let CustodyFamilyOutput::PersistEntitlementEnvelope(mut resp) = synth else {
                        return Ok(synth);
                    };
                    resp.blob_header = hdr;
                    let slot = inner.roles.entry(role).or_default();
                    slot.entitlement_records.push((
                        resp.entitlement_id.clone(),
                        resp.interval_index.clone(),
                        resp.parameter_set_digest.clone(),
                        resp.credential_form,
                        env_clone,
                        hdr,
                    ));
                    slot.active_headers.insert(hdr);
                    Ok(CustodyFamilyOutput::PersistEntitlementEnvelope(resp))
                }
                CustodyFamilyInput::ReadCustodiedMaterial(req) => {
                    let stored_hdr = {
                        let slot = inner.roles.entry(role).or_default();
                        check_read_query_provisioned(
                            role,
                            slot,
                            &req.query,
                            req.expected_blob_header,
                        )
                        .map_err(|detail| value_refusal(op, *detail, empty_unconsumed()))?
                    };
                    let mut out = build_conforming_read_output(plan, *req);
                    if let CustodyFamilyOutput::ReadCustodiedMaterial(ref mut resp) = out {
                        match &mut resp.material {
                            CustodiedMaterialView::HolderSeed { blob_header, .. }
                            | CustodiedMaterialView::RootIdentitySigningKey {
                                blob_header, ..
                            }
                            | CustodiedMaterialView::RootPqAnchorKey { blob_header, .. }
                            | CustodiedMaterialView::PublisherDerivationSeed {
                                blob_header, ..
                            }
                            | CustodiedMaterialView::DeviceMlDsa87SignerKey {
                                blob_header, ..
                            }
                            | CustodiedMaterialView::RecipientEnvelopeSecret {
                                blob_header, ..
                            }
                            | CustodiedMaterialView::EntitlementEnvelopeRecord {
                                blob_header,
                                ..
                            } => *blob_header = stored_hdr,
                            CustodiedMaterialView::ErasedRzIssuanceSecret(b) => {
                                b.blob_header = stored_hdr;
                            }
                        }
                    }
                    Ok(out)
                }
                CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
                    handle_verify_upgrade(&mut inner, plan, req)
                }
                CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
                    handle_finalize_upgrade(&mut inner, plan, req)
                }
                CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
                    handle_recover_root(&mut inner, plan, req)
                }
                CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
                    handle_purge(&mut inner, plan, req)
                }
            }
        })();

        Box::pin(std::future::ready(result))
    }
}
