//! Stateful per-role custody lifecycle state tracking and distinct `StageIdempotencyKey` allocation for [`super::contract_producer`] and [`super::contract_consumer`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, StageIdempotencyKey};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyMemberDeclaration, CustodyOperationKind, CustodyStagePlanParams,
    RecipientEnvelopeAlgebra,
};
use crate::port::{CustodyFamilyOutput, MAX_CUSTODY_OPERATION_BLOB_HEADERS};

use super::contract_samples::pick_from_set;
use super::contract_traits::deterministic_stage_key;

/// Monotonic distinct [`StageIdempotencyKey`] generator guaranteeing no two generated invocations share a key or collide with caller-supplied fixtures.
pub(super) struct DistinctStageKeyGenerator {
    seed: u64,
    next_seq: u64,
    reserved_keys: BTreeSet<StageIdempotencyKey>,
}

impl DistinctStageKeyGenerator {
    pub(super) fn new(seed: u64, reserved_keys: BTreeSet<StageIdempotencyKey>) -> Self {
        Self {
            seed,
            next_seq: 1_u64,
            reserved_keys,
        }
    }

    pub(super) fn next_key(&mut self, scope_kind: IdempotencyScopeKind) -> StageIdempotencyKey {
        loop {
            let seq = self.next_seq;
            self.next_seq = seq.saturating_add(1_u64);
            let candidate = deterministic_stage_key(self.seed, seq, scope_kind);
            if self.reserved_keys.insert(candidate) {
                return candidate;
            }
        }
    }
}

/// Ordered per-role lifecycle steps executed on every seeded producer and consumer contract pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LifecycleStep {
    ProvisionRootAuthority,
    ProvisionDeviceAndEnvelopeSecrets,
    StoreErasedRzIssuanceSecret,
    PersistEntitlementEnvelope,
    ReadCustodiedMaterial,
    VerifyAndStageInPlaceUpgrade,
    FinalizeVerifiedUpgrade,
    PreRecoveryPurge,
    RecoverRootFromHolderSeed,
    EndOfPassPurge,
}

impl LifecycleStep {
    pub(super) const ORDER: [Self; 10] = [
        Self::ProvisionRootAuthority,
        Self::ProvisionDeviceAndEnvelopeSecrets,
        Self::StoreErasedRzIssuanceSecret,
        Self::PersistEntitlementEnvelope,
        Self::ReadCustodiedMaterial,
        Self::VerifyAndStageInPlaceUpgrade,
        Self::FinalizeVerifiedUpgrade,
        Self::PreRecoveryPurge,
        Self::RecoverRootFromHolderSeed,
        Self::EndOfPassPurge,
    ];

    pub(super) const fn operation_kind(self) -> CustodyOperationKind {
        match self {
            Self::ProvisionRootAuthority => CustodyOperationKind::ProvisionRootAuthority,
            Self::ProvisionDeviceAndEnvelopeSecrets => {
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
            }
            Self::StoreErasedRzIssuanceSecret => CustodyOperationKind::StoreErasedRzIssuanceSecret,
            Self::PersistEntitlementEnvelope => CustodyOperationKind::PersistEntitlementEnvelope,
            Self::ReadCustodiedMaterial => CustodyOperationKind::ReadCustodiedMaterial,
            Self::VerifyAndStageInPlaceUpgrade => {
                CustodyOperationKind::VerifyAndStageInPlaceUpgrade
            }
            Self::FinalizeVerifiedUpgrade => CustodyOperationKind::FinalizeVerifiedUpgrade,
            Self::PreRecoveryPurge | Self::EndOfPassPurge => {
                CustodyOperationKind::PurgeRevokedDeviceCustody
            }
            Self::RecoverRootFromHolderSeed => CustodyOperationKind::RecoverRootFromHolderSeed,
        }
    }
}

#[derive(Clone)]
pub(super) struct StoredIssuanceRecord {
    pub(super) deployment_id: DeploymentId,
    pub(super) credential_form: CredentialForm,
    pub(super) blob_header: CustodyBlobHeader,
}

#[derive(Clone)]
pub(super) struct PersistedEnvelopeRecord {
    pub(super) entitlement_id: EntitlementId,
    pub(super) interval_index: IntervalIndex,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) credential_form: CredentialForm,
    pub(super) envelope: EnvelopeProduct,
    pub(super) blob_header: CustodyBlobHeader,
}

/// Captures auxiliary request values retained until `call_custody` succeeds so [`ActiveRoleCustodyState::record_output`] can thread them.
#[derive(Default)]
pub(super) struct PendingStepContext {
    pub(super) holder_seed_tag: Option<u8>,
    pub(super) persisted_envelope: Option<EnvelopeProduct>,
    pub(super) retained_upgrade_headers: BTreeSet<CustodyBlobHeader>,
}

/// Active provisioned custody records tracked for one `DeviceRole` across a lifecycle pass or stateful boundary sequence.
#[derive(Default)]
pub(super) struct ActiveRoleCustodyState {
    pub(super) principal_id: Option<PrincipalId>,
    pub(super) principal_id_form: Option<PrincipalIdFormDescriptor>,
    pub(super) holder_seed_tag: Option<u8>,
    pub(super) root_signing_scheme: Option<SignatureSchemeId>,
    pub(super) root_handshake_commitment: Option<HandshakeKeyCommitment>,
    pub(super) root_pq_anchor_commitment: Option<PqKeyCommitment>,
    pub(super) holder_seed_header: Option<CustodyBlobHeader>,
    pub(super) identity_signing_header: Option<CustodyBlobHeader>,
    pub(super) pq_anchor_header: Option<CustodyBlobHeader>,
    pub(super) publisher_seed_header: Option<CustodyBlobHeader>,
    pub(super) device_signer_header: Option<CustodyBlobHeader>,
    pub(super) device_signer_commitment: Option<HandshakeKeyCommitment>,
    pub(super) recipient_envelope_public_keys:
        BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>,
    pub(super) recipient_envelope_headers: BTreeMap<RecipientEnvelopeAlgebra, CustodyBlobHeader>,
    pub(super) stored_issuance: Option<StoredIssuanceRecord>,
    pub(super) persisted_envelopes: Vec<PersistedEnvelopeRecord>,
    pub(super) active_blob_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) last_staged_blob_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) last_superseded_blob_headers: BTreeSet<CustodyBlobHeader>,
}

impl ActiveRoleCustodyState {
    pub(super) fn has_active_custody(&self) -> bool {
        !self.active_blob_headers.is_empty()
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn bounded_active_headers(
        &self,
        plan: CustodyStagePlanParams,
    ) -> BTreeSet<CustodyBlobHeader> {
        let principal_form = self.principal_id_form;
        self.active_blob_headers
            .iter()
            .copied()
            .filter(|hdr| {
                hdr.device_role() == plan.device_role()
                    && hdr.blob_version() == plan.expected_blob_version()
                    && principal_form.is_none_or(|pf| hdr.principal_id_form() == pf)
            })
            .take(MAX_CUSTODY_OPERATION_BLOB_HEADERS)
            .collect()
    }

    pub(super) fn record_output(
        &mut self,
        output: &CustodyFamilyOutput,
        pending: PendingStepContext,
    ) {
        match output {
            CustodyFamilyOutput::ProvisionRootAuthority(resp) => {
                self.principal_id = Some(resp.principal_id.clone());
                self.principal_id_form = Some(resp.principal_id.form_descriptor());
                self.holder_seed_tag = pending.holder_seed_tag;
                self.root_signing_scheme = Some(resp.signing_scheme);
                self.root_handshake_commitment = Some(resp.handshake_commitment.clone());
                self.root_pq_anchor_commitment = Some(resp.pq_anchor_commitment.clone());
                self.holder_seed_header = Some(resp.holder_seed_header);
                self.identity_signing_header = Some(resp.identity_signing_header);
                self.pq_anchor_header = Some(resp.pq_anchor_header);
                self.publisher_seed_header = resp.publisher_seed_header;
                self.active_blob_headers.insert(resp.holder_seed_header);
                self.active_blob_headers
                    .insert(resp.identity_signing_header);
                self.active_blob_headers.insert(resp.pq_anchor_header);
                if let Some(pub_hdr) = resp.publisher_seed_header {
                    self.active_blob_headers.insert(pub_hdr);
                }
            }
            CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(resp) => {
                self.principal_id = Some(resp.principal_id.clone());
                self.principal_id_form = Some(resp.principal_id.form_descriptor());
                self.device_signer_header = Some(resp.device_signer_header);
                self.device_signer_commitment = Some(resp.device_signer_commitment.clone());
                self.active_blob_headers.insert(resp.device_signer_header);
                self.recipient_envelope_public_keys.clear();
                self.recipient_envelope_headers.clear();
                for (&alg, entry) in &resp.recipient_envelope_keys {
                    self.recipient_envelope_public_keys
                        .insert(alg, entry.public_key.clone());
                    self.recipient_envelope_headers
                        .insert(alg, entry.blob_header);
                    self.active_blob_headers.insert(entry.blob_header);
                }
            }
            CustodyFamilyOutput::StoreErasedRzIssuanceSecret(resp) => {
                self.stored_issuance = Some(StoredIssuanceRecord {
                    deployment_id: resp.deployment_id.clone(),
                    credential_form: resp.credential_form,
                    blob_header: resp.blob_header,
                });
                self.active_blob_headers.insert(resp.blob_header);
            }
            CustodyFamilyOutput::PersistEntitlementEnvelope(resp) => {
                if let Some(envelope) = pending.persisted_envelope {
                    self.persisted_envelopes.push(PersistedEnvelopeRecord {
                        entitlement_id: resp.entitlement_id.clone(),
                        interval_index: resp.interval_index.clone(),
                        parameter_set_digest: resp.parameter_set_digest.clone(),
                        credential_form: resp.credential_form,
                        envelope,
                        blob_header: resp.blob_header,
                    });
                }
                self.active_blob_headers.insert(resp.blob_header);
            }
            CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(resp) => {
                self.last_staged_blob_headers = resp.staged_blob_headers.clone();
                self.last_superseded_blob_headers = pending.retained_upgrade_headers;
            }
            CustodyFamilyOutput::FinalizeVerifiedUpgrade(resp) => {
                for superseded in &self.last_superseded_blob_headers {
                    self.active_blob_headers.remove(superseded);
                }
                for &active in &resp.active_blob_headers {
                    self.active_blob_headers.insert(active);
                }
                self.last_staged_blob_headers.clear();
                self.last_superseded_blob_headers.clear();
            }
            CustodyFamilyOutput::RecoverRootFromHolderSeed(resp) => {
                self.clear();
                self.principal_id = Some(resp.recovered_principal.clone());
                self.principal_id_form = Some(resp.recovered_principal.form_descriptor());
                self.holder_seed_tag = pending.holder_seed_tag;
                self.root_signing_scheme = Some(resp.signing_scheme);
                self.root_handshake_commitment = Some(resp.handshake_commitment.clone());
                self.root_pq_anchor_commitment = Some(resp.pq_anchor_commitment.clone());
                self.holder_seed_header = Some(resp.holder_seed_header);
                self.identity_signing_header = Some(resp.identity_signing_header);
                self.pq_anchor_header = Some(resp.pq_anchor_header);
                self.publisher_seed_header = resp.publisher_seed_header;
                self.active_blob_headers.insert(resp.holder_seed_header);
                self.active_blob_headers
                    .insert(resp.identity_signing_header);
                self.active_blob_headers.insert(resp.pq_anchor_header);
                if let Some(pub_hdr) = resp.publisher_seed_header {
                    self.active_blob_headers.insert(pub_hdr);
                }
                for (&alg, entry) in &resp.recovered_envelope_keys {
                    self.recipient_envelope_public_keys
                        .insert(alg, entry.public_key.clone());
                    self.recipient_envelope_headers
                        .insert(alg, entry.blob_header);
                    self.active_blob_headers.insert(entry.blob_header);
                }
                for &hdr in &resp.restored_entitlement_headers {
                    self.active_blob_headers.insert(hdr);
                }
            }
            CustodyFamilyOutput::PurgeRevokedDeviceCustody(_) => {
                self.clear();
            }
            CustodyFamilyOutput::ReadCustodiedMaterial(_) => {}
        }
    }
}

pub(super) fn pick_covered_upgrade_suite(
    declaration: &CustodyMemberDeclaration,
    allowed_algebras: &BTreeSet<RecipientEnvelopeAlgebra>,
    step: usize,
) -> Option<CredentialForm> {
    let candidates: Vec<CredentialForm> = declaration
        .supported_upgrade_verification_suites()
        .iter()
        .copied()
        .filter(|&suite| {
            allowed_algebras.contains(&RecipientEnvelopeAlgebra::for_credential_form(suite))
        })
        .collect();
    if candidates.is_empty() {
        return pick_from_set(declaration.supported_upgrade_verification_suites(), step);
    }
    Some(candidates[step.rem_euclid(candidates.len())])
}
