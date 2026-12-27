//! Pure deterministic `HARD`-finalized `B_freeze` state export integrity verifier for [`super`] (`LC-01`, `CD-04`, `CR-04@v3`, `X33@v2`, `XA-01@v2`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{KeyedDigestParams, SecretCustodyClass};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdReceiptParams, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, EntitlementIdFormDescriptor, EntitlementIdReceiptParams,
    IntervalIndexReceiptParams, ParameterSetDigestReceiptParams, PrincipalId,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductReceiptParams;
use protocol_products::key_commitment::{PqKeyCommitmentReceiptParams, PqKeyCommitmentView};

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::decode_envelope::is_stage_one_base_envelope_form;
use super::interface::{
    BaseFreezeExportSnapshotInput, MAX_B_FREEZE_EXPORT_RECORDS, VerifiedBaseFreezeExport,
};
use super::interface_async::{VerifyHardBFreezeExportParams, VerifyHardBFreezeExportReturn};

const B_FREEZE_EXPORT_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.base.b_freeze.export.v1";

/// Validates a `HARD`-finalized `B_freeze` state export snapshot fail-closed (`LC-01`, `CD-04`, `CR-04@v3`, `X33@v2`, `XA-01@v2`).
pub fn verify_hard_b_freeze_export(
    params: VerifyHardBFreezeExportParams<'_>,
    snapshot: &BaseFreezeExportSnapshotInput,
) -> VerifyHardBFreezeExportReturn {
    let inconsistent = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
        })
    };
    if !snapshot
        .settlement_tier
        .satisfies_minimum(SettlementTierIdentifier::Hard)
    {
        return Err(inconsistent());
    }
    if params.max_total_records == 0
        || params.max_total_records > MAX_B_FREEZE_EXPORT_RECORDS
        || snapshot.freeze_block_number == 0
        || snapshot.freeze_block_hash == [0_u8; 32]
        || snapshot.state_root == [0_u8; 32]
    {
        return Err(inconsistent());
    }
    let total_records = snapshot
        .account_bindings
        .len()
        .checked_add(snapshot.deployments.len())
        .and_then(|n| n.checked_add(snapshot.entitlement_envelopes.len()))
        .and_then(|n| n.checked_add(snapshot.active_escrow_locks.len()))
        .ok_or_else(inconsistent)?;
    if total_records == 0 || total_records > params.max_total_records {
        return Err(inconsistent());
    }
    for secret_form in &snapshot.exported_secret_forms {
        if secret_form.custody_class() == SecretCustodyClass::MemoryOnly {
            return Err(inconsistent());
        }
    }

    let mut seen_accounts: BTreeSet<PrincipalId> = BTreeSet::new();
    for entry in &snapshot.account_bindings {
        if entry.account_principal.form_descriptor() != PrincipalIdFormDescriptor::EvmBytes20 {
            return Err(inconsistent());
        }
        let _ = entry
            .account_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
            })
            .map_err(|_| inconsistent())?;
        if !seen_accounts.insert(entry.account_principal.clone()) {
            return Err(inconsistent());
        }
        let pq_form = entry.pq_key_commitment.form_descriptor();
        let pq_view = entry
            .pq_key_commitment
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: pq_form,
            })
            .map_err(|_| inconsistent())?;
        let scheme = match pq_view {
            PqKeyCommitmentView::InitialAnchor(v) => v.scheme_id,
            PqKeyCommitmentView::RotationGuarded(v) => v.scheme_id,
        };
        if !scheme.has_pq_rotation_and_migration_authority() {
            return Err(inconsistent());
        }
    }

    let mut seen_deployments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]> = BTreeSet::new();
    for dep in &snapshot.deployments {
        if dep.allocation_single_use_form.scope() != SingleUseScope::Unscoped
            || dep.allocation_single_use_form.payload_kind() != SingleUsePayloadKind::Public
        {
            return Err(inconsistent());
        }
        let dep_view = dep
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|_| inconsistent())?;
        let _ = dep
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: dep.parameter_set_digest.form_descriptor(),
            })
            .map_err(|_| inconsistent())?;
        let _ = dep
            .compatibility_suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: dep.compatibility_suite_id.form_descriptor(),
            })
            .map_err(|_| inconsistent())?;
        if !seen_deployments.insert(dep_view.bytes) {
            return Err(inconsistent());
        }
    }

    for env_entry in &snapshot.entitlement_envelopes {
        let env_dep_view = env_entry
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|_| inconsistent())?;
        if !seen_deployments.contains(&env_dep_view.bytes) {
            return Err(inconsistent());
        }
        let _ = env_entry
            .entitlement_id
            .decode_receipt(EntitlementIdReceiptParams {
                accepted_form: EntitlementIdFormDescriptor::EvmUint256,
            })
            .map_err(|_| inconsistent())?;
        let _ = env_entry
            .interval_index
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: env_entry.interval_index.form_descriptor(),
            })
            .map_err(|_| inconsistent())?;
        let _ = env_entry
            .recipient_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
            })
            .map_err(|_| inconsistent())?;
        let env_form = env_entry.envelope.form_descriptor();
        if !is_stage_one_base_envelope_form(env_form) {
            return Err(inconsistent());
        }
        let _ = env_entry
            .envelope
            .decode_receipt(EnvelopeProductReceiptParams {
                accepted_form: env_form,
            })
            .map_err(|_| inconsistent())?;
    }

    for lock in &snapshot.active_escrow_locks {
        let lock_dep_view = lock
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|_| inconsistent())?;
        if lock.lock_id == [0_u8; 32] || !seen_deployments.contains(&lock_dep_view.bytes) {
            return Err(inconsistent());
        }
        let _ = lock
            .buyer_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
            })
            .map_err(|_| inconsistent())?;
    }

    let verified_export_digest = match (params.integrity_digest_secret, params.integrity_digest_key)
    {
        (Some(secret), Some(key)) => {
            let _ = secret.expose_for_custody().map_err(|_| inconsistent())?;
            let digest = secret
                .keyed_digest(KeyedDigestParams {
                    digest_key: key,
                    customization: B_FREEZE_EXPORT_DIGEST_CUSTOMIZATION,
                    context: params.integrity_digest_context,
                })
                .map_err(|_| inconsistent())?;
            Some(digest.bytes)
        }
        (Some(_), None) | (None, Some(_)) => return Err(inconsistent()),
        (None, None) => None,
    };

    Ok(VerifiedBaseFreezeExport {
        freeze_block_number: snapshot.freeze_block_number,
        freeze_block_hash: snapshot.freeze_block_hash,
        settlement_tier: snapshot.settlement_tier,
        state_root: snapshot.state_root,
        account_binding_count: snapshot.account_bindings.len(),
        deployment_count: snapshot.deployments.len(),
        entitlement_envelope_count: snapshot.entitlement_envelopes.len(),
        active_escrow_lock_count: snapshot.active_escrow_locks.len(),
        verified_export_digest,
    })
}

impl VerifiedBaseFreezeExport {
    /// Verified `B_freeze` block number.
    #[must_use]
    pub const fn freeze_block_number(&self) -> u64 {
        self.freeze_block_number
    }

    /// Verified `32`-byte `B_freeze` block hash.
    #[must_use]
    pub const fn freeze_block_hash(&self) -> &[u8; 32] {
        &self.freeze_block_hash
    }

    /// Verified `HARD`/`Settled` settlement finality tier.
    #[must_use]
    pub const fn settlement_tier(&self) -> SettlementTierIdentifier {
        self.settlement_tier
    }

    /// Verified `32`-byte exported state root.
    #[must_use]
    pub const fn state_root(&self) -> &[u8; 32] {
        &self.state_root
    }

    /// Count of verified account `ML-DSA-87` `pq_key_commitment` bindings.
    #[must_use]
    pub const fn account_binding_count(&self) -> usize {
        self.account_binding_count
    }

    /// Count of verified registered deployments.
    #[must_use]
    pub const fn deployment_count(&self) -> usize {
        self.deployment_count
    }

    /// Count of verified Stage-1 `Base` entitlement `E_n` credential envelopes.
    #[must_use]
    pub const fn entitlement_envelope_count(&self) -> usize {
        self.entitlement_envelope_count
    }

    /// Count of verified active First Finder escrow locks.
    #[must_use]
    pub const fn active_escrow_lock_count(&self) -> usize {
        self.active_escrow_lock_count
    }

    /// Optional `64`-byte `KMAC256` export integrity digest.
    #[must_use]
    pub const fn verified_export_digest(&self) -> Option<&[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.verified_export_digest.as_ref()
    }
}
