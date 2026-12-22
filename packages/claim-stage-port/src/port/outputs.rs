//! Implementations of [`ClaimAuthorityReceiptOutput`], [`ClaimHandoverAcceptanceOutput`], [`ClaimEscrowOutput`], and [`AddedSidecarOutput`] for [`super`].

use std::collections::{BTreeMap, HashSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeProduct};
use protocol_products::intent_and_voucher_forms::{ClaimVoucherFormDescriptor, VoucherNonce};
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRootProduct};
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use crate::declaration::{
    ClaimStageOutputFormDescriptor, ClaimStageOutputSlot, IssuanceHandoverPolicy,
    MAX_CLAIM_SET_RECORD_COUNT, MAX_LIVE_PARAMETER_SETS_PER_ASSET, MIN_CLAIM_SET_RECORD_COUNT,
    MIN_LIVE_PARAMETER_SETS_AT_CLAIM, SidecarMutationPolicy,
};

use super::error_and_kind::{validate_swarm_locators, voucher_caip2_namespace};
use super::interface_error::ClaimStagePortValidationError;
use super::interface_outputs::{
    AddedSidecarOutput, AddedSidecarOutputConstructorParams, AddedSidecarOutputReturn,
    ClaimAuthorityReceiptOutput, ClaimAuthorityReceiptOutputConstructorParams,
    ClaimAuthorityReceiptOutputReturn, ClaimEscrowOutput, ClaimHandoverAcceptanceOutput,
    ClaimHandoverAcceptanceOutputConstructorParams, ClaimHandoverAcceptanceOutputReturn,
};

impl ClaimAuthorityReceiptOutput {
    /// Validates non-zero `verifier_key_id`, principal-voucher alignment, `1..=MAX_CLAIM_SET_RECORD_COUNT` duplicate-free deployments, `ClaimSet` root role, `2..=32` live parameter sets, and non-zero settlement timestamp (`PC-03`, `PC-05`, `PC-06`, `PC-07`, `X33`).
    pub fn try_new(
        params: ClaimAuthorityReceiptOutputConstructorParams,
    ) -> ClaimAuthorityReceiptOutputReturn {
        if params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimStagePortValidationError::ZeroVerifierKeyId);
        }
        let principal_form = params.claimant_principal.form_descriptor();
        if principal_form != params.voucher_form.principal_form() {
            return Err(ClaimStagePortValidationError::PrincipalNamespaceMismatch {
                caip2_namespace: voucher_caip2_namespace(params.voucher_form),
                principal_form,
            });
        }
        let max_claimed_count = usize::try_from(MAX_CLAIM_SET_RECORD_COUNT).unwrap_or(usize::MAX);
        let min_claimed_count = usize::try_from(MIN_CLAIM_SET_RECORD_COUNT).unwrap_or(1);
        let actual_claimed_count = params.claimed_deployment_ids.len();
        if actual_claimed_count < min_claimed_count || actual_claimed_count > max_claimed_count {
            return Err(
                ClaimStagePortValidationError::ClaimedDeploymentCountOutOfBounds {
                    min_count: min_claimed_count,
                    max_count: max_claimed_count,
                    actual_count: actual_claimed_count,
                },
            );
        }
        let mut seen_deployments: HashSet<&DeploymentId> =
            HashSet::with_capacity(actual_claimed_count);
        for deployment_id in &params.claimed_deployment_ids {
            if !seen_deployments.insert(deployment_id) {
                return Err(ClaimStagePortValidationError::DuplicateClaimedDeploymentId);
            }
        }
        let root_role = params.claim_set_root.form().role();
        if root_role != MerkleObjectRole::ClaimSet {
            return Err(ClaimStagePortValidationError::InvalidClaimSetRootRole {
                actual_role: root_role,
            });
        }
        if !(MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET)
            .contains(&params.live_parameter_set_count)
        {
            return Err(
                ClaimStagePortValidationError::LiveParameterSetCountOutOfBounds {
                    actual_count: params.live_parameter_set_count,
                    min_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
                    max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
                },
            );
        }
        if params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(ClaimStagePortValidationError::ZeroSettlementTimestamp);
        }
        Ok(Self {
            voucher_form: params.voucher_form,
            spent_voucher_nonce: params.spent_voucher_nonce,
            verifier_key_id: params.verifier_key_id,
            claimant_principal: params.claimant_principal,
            claimant_parameter_set_form: params.claimant_parameter_set_form,
            claimant_parameter_set_digest: params.claimant_parameter_set_digest,
            compatibility_suite_id: params.compatibility_suite_id,
            claimed_deployment_ids: params.claimed_deployment_ids,
            claim_set_root: params.claim_set_root,
            live_parameter_set_count: params.live_parameter_set_count,
            execution_scope: params.execution_scope,
            custody_mode: params.custody_mode,
            outcome_record_version: params.outcome_record_version,
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
        })
    }

    /// Returns the settled [`ClaimVoucherFormDescriptor`].
    #[must_use]
    pub const fn voucher_form(&self) -> ClaimVoucherFormDescriptor {
        self.voucher_form
    }

    /// Returns the spent [`VoucherNonce`].
    #[must_use]
    pub const fn spent_voucher_nonce(&self) -> VoucherNonce {
        self.spent_voucher_nonce
    }

    /// Borrows the validated non-zero `64`-byte `verifier_key_id`.
    #[must_use]
    pub const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.verifier_key_id
    }

    /// Borrows the claimant [`PrincipalId`].
    #[must_use]
    pub const fn claimant_principal(&self) -> &PrincipalId {
        &self.claimant_principal
    }

    /// Returns the newly registered claimant [`ParameterSetFormDescriptor`].
    #[must_use]
    pub const fn claimant_parameter_set_form(&self) -> ParameterSetFormDescriptor {
        self.claimant_parameter_set_form
    }

    /// Borrows the newly registered claimant [`ParameterSetDigest`].
    #[must_use]
    pub const fn claimant_parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.claimant_parameter_set_digest
    }

    /// Borrows the bound [`CompatibilitySuiteId`].
    #[must_use]
    pub const fn compatibility_suite_id(&self) -> &CompatibilitySuiteId {
        &self.compatibility_suite_id
    }

    /// Borrows the claimed [`DeploymentId`] slice.
    #[must_use]
    pub fn claimed_deployment_ids(&self) -> &[DeploymentId] {
        &self.claimed_deployment_ids
    }

    /// Borrows the `ClaimSet` [`MerkleRootProduct`].
    #[must_use]
    pub const fn claim_set_root(&self) -> &MerkleRootProduct {
        &self.claim_set_root
    }

    /// Returns the simultaneous live parameter-set count.
    #[must_use]
    pub const fn live_parameter_set_count(&self) -> u16 {
        self.live_parameter_set_count
    }

    /// Returns the durable [`ExecutionIdempotencyScopeKind`].
    #[must_use]
    pub const fn execution_scope(&self) -> ExecutionIdempotencyScopeKind {
        self.execution_scope
    }

    /// Returns the durable [`OutputSlotCustodyMode`].
    #[must_use]
    pub const fn custody_mode(&self) -> OutputSlotCustodyMode {
        self.custody_mode
    }

    /// Returns the additive [`SettlementOutcomeRecordVersion`].
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns the authorizing [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// Returns the settlement timestamp in Unix milliseconds.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        self.settled_at_unix_millis
    }

    /// Projects [`ClaimStageOutputFormDescriptor::AuthorityReceipt`] without decoding payload bytes.
    #[must_use]
    pub const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor {
        ClaimStageOutputFormDescriptor::AuthorityReceipt {
            voucher_form: self.voucher_form,
            principal_form: self.claimant_principal.form_descriptor(),
            claimant_parameter_set_form: self.claimant_parameter_set_form,
            parameter_set_digest_form: self.claimant_parameter_set_digest.form_descriptor(),
            suite_id_form: self.compatibility_suite_id.form_descriptor(),
            execution_scope: self.execution_scope,
            custody_mode: self.custody_mode,
            outcome_record_version: self.outcome_record_version,
        }
    }
}

impl ClaimHandoverAcceptanceOutput {
    /// Validates `CD-06` encrypted single-use handover acceptance output invariants.
    pub fn try_new(
        params: ClaimHandoverAcceptanceOutputConstructorParams,
    ) -> ClaimHandoverAcceptanceOutputReturn {
        if params.handover_policy != IssuanceHandoverPolicy::EncryptedWithCompatibilityProof {
            return Err(
                ClaimStagePortValidationError::InvalidHandoverAcceptancePolicy {
                    actual_policy: params.handover_policy,
                },
            );
        }
        if params.custody_mode != OutputSlotCustodyMode::EncryptedSingleUseClaimOnce {
            return Err(
                ClaimStagePortValidationError::InvalidHandoverAcceptanceCustodyMode {
                    actual_mode: params.custody_mode,
                },
            );
        }
        if params
            .encrypted_handover_envelope
            .form_descriptor()
            .envelope_algebra()
            != params.envelope_algebra
        {
            return Err(ClaimStagePortValidationError::EnvelopeMismatch);
        }
        if params
            .verified_compatibility_statement
            .form_descriptor()
            .expected_proof_form()
            != params.verified_compatibility_proof.form_descriptor()
        {
            return Err(ClaimStagePortValidationError::StatementProofMismatch);
        }
        Ok(Self {
            issuance_secret_form: params.issuance_secret_form,
            handover_policy: params.handover_policy,
            envelope_algebra: params.envelope_algebra,
            custody_mode: params.custody_mode,
            parameter_set_digest: params.parameter_set_digest,
            encrypted_handover_envelope: params.encrypted_handover_envelope,
            verified_compatibility_statement: params.verified_compatibility_statement,
            verified_compatibility_proof: params.verified_compatibility_proof,
        })
    }

    /// Returns the handed-over [`IssuanceSecretFormDescriptor`].
    #[must_use]
    pub const fn issuance_secret_form(&self) -> IssuanceSecretFormDescriptor {
        self.issuance_secret_form
    }

    /// Returns the [`IssuanceHandoverPolicy`].
    #[must_use]
    pub const fn handover_policy(&self) -> IssuanceHandoverPolicy {
        self.handover_policy
    }

    /// Returns the protecting [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }

    /// Returns the single-use [`OutputSlotCustodyMode`].
    #[must_use]
    pub const fn custody_mode(&self) -> OutputSlotCustodyMode {
        self.custody_mode
    }

    /// Borrows the bound escrow [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }

    /// Borrows the encrypted handover [`EnvelopeProduct`].
    #[must_use]
    pub const fn encrypted_handover_envelope(&self) -> &EnvelopeProduct {
        &self.encrypted_handover_envelope
    }

    /// Borrows the verified compatibility [`DeliveryStatementProduct`].
    #[must_use]
    pub const fn verified_compatibility_statement(&self) -> &DeliveryStatementProduct {
        &self.verified_compatibility_statement
    }

    /// Borrows the verified compatibility [`DeliveryProofProduct`].
    #[must_use]
    pub const fn verified_compatibility_proof(&self) -> &DeliveryProofProduct {
        &self.verified_compatibility_proof
    }

    /// Projects [`ClaimStageOutputFormDescriptor::HandoverAcceptance`] without decoding payload bytes.
    #[must_use]
    pub const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor {
        ClaimStageOutputFormDescriptor::HandoverAcceptance {
            issuance_secret_form: self.issuance_secret_form,
            handover_policy: self.handover_policy,
            envelope_algebra: self.envelope_algebra,
            custody_mode: self.custody_mode,
        }
    }
}

impl ClaimEscrowOutput {
    /// Projects exact `BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>` including optional `HandoverAcceptance`.
    #[must_use]
    pub fn output_slot_forms(
        &self,
    ) -> BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor> {
        let mut forms = BTreeMap::new();
        forms.insert(
            ClaimStageOutputSlot::AuthorityReceipt,
            self.authority_receipt.output_form_descriptor(),
        );
        if let Some(handover) = &self.handover_acceptance {
            forms.insert(
                ClaimStageOutputSlot::HandoverAcceptance,
                handover.output_form_descriptor(),
            );
        }
        forms
    }
}

impl AddedSidecarOutput {
    /// Validates `LC-09` zero-re-encryption sidecar-addition output invariants.
    pub fn try_new(params: AddedSidecarOutputConstructorParams) -> AddedSidecarOutputReturn {
        if params.mutation_policy != SidecarMutationPolicy::AppendForNewlyLiveSet {
            return Err(
                ClaimStagePortValidationError::InvalidAddedSidecarMutationPolicy {
                    actual_policy: params.mutation_policy,
                },
            );
        }
        let sidecar_role = params.sidecar_root.form().role();
        if sidecar_role != MerkleObjectRole::Sidecar {
            return Err(ClaimStagePortValidationError::InvalidSidecarRootRole {
                actual_role: sidecar_role,
            });
        }
        let ciphertext_role = params.unchanged_ciphertext_root.form().role();
        if ciphertext_role != MerkleObjectRole::Ciphertext {
            return Err(ClaimStagePortValidationError::InvalidCiphertextRootRole {
                actual_role: ciphertext_role,
            });
        }
        let sidecar_locator_form = validate_swarm_locators(
            &params.sidecar_locators,
            SwarmLocatorScope::DeploymentSidecar,
            MAX_LOCATORS_PER_SWARM_OBJECT,
        )?;
        if params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(ClaimStagePortValidationError::ZeroSettlementTimestamp);
        }
        Ok(Self {
            deployment_id: params.deployment_id,
            parameter_set_digest: params.parameter_set_digest,
            sidecar_entry_form: params.sidecar_entry_form,
            sidecar_root: params.sidecar_root,
            sidecar_locators: params.sidecar_locators,
            sidecar_locator_form,
            unchanged_ciphertext_root: params.unchanged_ciphertext_root,
            mutation_policy: params.mutation_policy,
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
        })
    }

    /// Borrows the target [`DeploymentId`].
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Borrows the newly live [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }

    /// Returns the uniform [`SidecarEntryFormDescriptor`].
    #[must_use]
    pub const fn sidecar_entry_form(&self) -> SidecarEntryFormDescriptor {
        self.sidecar_entry_form
    }

    /// Borrows the appended `Sidecar` [`MerkleRootProduct`].
    #[must_use]
    pub const fn sidecar_root(&self) -> &MerkleRootProduct {
        &self.sidecar_root
    }

    /// Borrows the validated `DeploymentSidecar` [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn sidecar_locators(&self) -> &[SwarmLocatorProduct] {
        &self.sidecar_locators
    }

    /// Borrows the unchanged `Ciphertext` [`MerkleRootProduct`].
    #[must_use]
    pub const fn unchanged_ciphertext_root(&self) -> &MerkleRootProduct {
        &self.unchanged_ciphertext_root
    }

    /// Returns the [`SidecarMutationPolicy`].
    #[must_use]
    pub const fn mutation_policy(&self) -> SidecarMutationPolicy {
        self.mutation_policy
    }

    /// Returns the authorizing [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// Returns the settlement timestamp in Unix milliseconds.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        self.settled_at_unix_millis
    }

    /// Projects [`ClaimStageOutputFormDescriptor::AddedSidecar`] without decoding payload bytes.
    #[must_use]
    pub fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor {
        ClaimStageOutputFormDescriptor::AddedSidecar {
            deployment_id_form: self.deployment_id.form_descriptor(),
            parameter_set_digest_form: self.parameter_set_digest.form_descriptor(),
            sidecar_entry_form: self.sidecar_entry_form,
            sidecar_root_form: self.sidecar_root.form(),
            sidecar_locator_form: self.sidecar_locator_form,
            mutation_policy: self.mutation_policy,
        }
    }
}
