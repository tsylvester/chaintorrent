//! Implementations of [`SuccessorHashCardOutput`], [`MigratedCredentialOutput`], [`RetiredParameterSetOutput`], [`ClaimStageOutput`], and [`ClaimStageSettlementObservation`] for [`super`].

use std::collections::{BTreeMap, HashSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, MAX_LOCATORS_PER_SWARM_OBJECT,
};
use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct,
};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, IntervalIndexFormDescriptor, ParameterSetDigest,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRootProduct};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use crate::declaration::{
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
    MAX_LIVE_PARAMETER_SETS_PER_ASSET, MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
    ParameterSetLifecycleAction,
};

use super::error_and_kind::validate_swarm_locators;
use super::interface_error::{
    ClaimStageObservationKind, ClaimStagePortValidationError, MAX_SUCCESSOR_SIDECAR_LOCATORS,
};
use super::interface_outputs::{
    ClaimStageOutput, ClaimStageSettlementObservation, MigratedCredentialOutput,
    MigratedCredentialOutputConstructorParams, MigratedCredentialOutputReturn,
    RetiredParameterSetOutput, RetiredParameterSetOutputConstructorParams,
    RetiredParameterSetOutputReturn, SuccessorHashCardOutput,
    SuccessorHashCardOutputConstructorParams, SuccessorHashCardOutputReturn,
};

impl SuccessorHashCardOutput {
    /// Validates `PC-05`, `CD-06`, and `LC-09` complete live-set successor hash-card output invariants.
    pub fn try_new(
        params: SuccessorHashCardOutputConstructorParams,
    ) -> SuccessorHashCardOutputReturn {
        let plaintext_form = params.plaintext_root.form();
        if plaintext_form.role() != MerkleObjectRole::Plaintext {
            return Err(ClaimStagePortValidationError::InvalidPlaintextRootRole {
                actual_role: plaintext_form.role(),
            });
        }
        let hash_card_form = params.hash_card.form_descriptor();
        if let Some(disclosure_mode) = plaintext_form.disclosure_mode()
            && !hash_card_form.admits_disclosure_mode(disclosure_mode)
        {
            return Err(
                ClaimStagePortValidationError::HashCardDisclosureDisallowed {
                    hash_card_form,
                    disclosure_mode,
                },
            );
        }
        let ciphertext_role = params.ciphertext_root.form().role();
        if ciphertext_role != MerkleObjectRole::Ciphertext {
            return Err(ClaimStagePortValidationError::InvalidCiphertextRootRole {
                actual_role: ciphertext_role,
            });
        }
        let ciphertext_locator_form = validate_swarm_locators(
            &params.ciphertext_locators,
            SwarmLocatorScope::DeploymentCiphertext,
            MAX_LOCATORS_PER_SWARM_OBJECT,
        )?;
        let sidecar_locator_form = validate_swarm_locators(
            &params.sidecar_locators,
            SwarmLocatorScope::DeploymentSidecar,
            MAX_SUCCESSOR_SIDECAR_LOCATORS,
        )?;
        let min_covered = usize::from(MIN_LIVE_PARAMETER_SETS_AT_CLAIM);
        let max_covered = usize::from(MAX_LIVE_PARAMETER_SETS_PER_ASSET);
        let actual_covered = params.covered_parameter_set_digests.len();
        if actual_covered < min_covered || actual_covered > max_covered {
            return Err(
                ClaimStagePortValidationError::CoveredParameterSetCountOutOfBounds {
                    min_count: min_covered,
                    max_count: max_covered,
                    actual_count: actual_covered,
                },
            );
        }
        let mut seen_digests: HashSet<&ParameterSetDigest> = HashSet::with_capacity(actual_covered);
        for digest in &params.covered_parameter_set_digests {
            if !seen_digests.insert(digest) {
                return Err(ClaimStagePortValidationError::DuplicateCoveredParameterSetDigest);
            }
        }
        if params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(ClaimStagePortValidationError::ZeroSettlementTimestamp);
        }
        Ok(Self {
            hash_card: params.hash_card,
            deployment_id: params.deployment_id,
            piece_geometry: params.piece_geometry,
            plaintext_root: params.plaintext_root,
            ciphertext_root: params.ciphertext_root,
            sidecar_entry_form: params.sidecar_entry_form,
            ciphertext_locators: params.ciphertext_locators,
            ciphertext_locator_form,
            sidecar_locators: params.sidecar_locators,
            sidecar_locator_form,
            covered_parameter_set_digests: params.covered_parameter_set_digests,
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
        })
    }

    /// Borrows the published [`DeploymentHashCardProduct`].
    #[must_use]
    pub const fn hash_card(&self) -> &DeploymentHashCardProduct {
        &self.hash_card
    }

    /// Borrows the successor [`DeploymentId`].
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Borrows the successor [`PieceGeometryProduct`].
    #[must_use]
    pub const fn piece_geometry(&self) -> &PieceGeometryProduct {
        &self.piece_geometry
    }

    /// Borrows the `Plaintext` [`MerkleRootProduct`].
    #[must_use]
    pub const fn plaintext_root(&self) -> &MerkleRootProduct {
        &self.plaintext_root
    }

    /// Borrows the `Ciphertext` [`MerkleRootProduct`].
    #[must_use]
    pub const fn ciphertext_root(&self) -> &MerkleRootProduct {
        &self.ciphertext_root
    }

    /// Returns the uniform [`SidecarEntryFormDescriptor`].
    #[must_use]
    pub const fn sidecar_entry_form(&self) -> SidecarEntryFormDescriptor {
        self.sidecar_entry_form
    }

    /// Borrows the validated `DeploymentCiphertext` [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn ciphertext_locators(&self) -> &[SwarmLocatorProduct] {
        &self.ciphertext_locators
    }

    /// Borrows the validated `DeploymentSidecar` [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn sidecar_locators(&self) -> &[SwarmLocatorProduct] {
        &self.sidecar_locators
    }

    /// Borrows the covered live [`ParameterSetDigest`] slice.
    #[must_use]
    pub fn covered_parameter_set_digests(&self) -> &[ParameterSetDigest] {
        &self.covered_parameter_set_digests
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

    /// Projects [`ClaimStageOutputFormDescriptor::SuccessorHashCard`] without decoding payload bytes.
    #[must_use]
    pub fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor {
        ClaimStageOutputFormDescriptor::SuccessorHashCard {
            hash_card_form: self.hash_card.form_descriptor(),
            deployment_id_form: self.deployment_id.form_descriptor(),
            piece_geometry_form: self.piece_geometry.form(),
            plaintext_root_form: self.plaintext_root.form(),
            ciphertext_root_form: self.ciphertext_root.form(),
            sidecar_entry_form: self.sidecar_entry_form,
            ciphertext_locator_form: self.ciphertext_locator_form,
            sidecar_locator_form: self.sidecar_locator_form,
        }
    }
}

impl MigratedCredentialOutput {
    /// Validates `CD-06` voluntary post-genesis credential replacement output invariants.
    pub fn try_new(
        params: MigratedCredentialOutputConstructorParams,
    ) -> MigratedCredentialOutputReturn {
        if params.purpose != DeliveryPurpose::Replacement {
            return Err(
                ClaimStagePortValidationError::InvalidReplacementDeliveryPurpose {
                    actual_purpose: params.purpose,
                },
            );
        }
        let statement_form = params.delivery_statement.form_descriptor();
        let proof_form = params.delivery_proof.form_descriptor();
        if !statement_form.admits_purpose(DeliveryPurpose::Replacement)
            || !proof_form.admits_purpose(DeliveryPurpose::Replacement)
        {
            return Err(
                ClaimStagePortValidationError::InvalidReplacementDeliveryPurpose {
                    actual_purpose: DeliveryPurpose::Replacement,
                },
            );
        }
        let interval_form = params.new_interval.form_descriptor();
        if interval_form != IntervalIndexFormDescriptor::PostGenesisPositive {
            return Err(
                ClaimStagePortValidationError::InvalidReplacementIntervalForm {
                    actual_form: interval_form,
                },
            );
        }
        if statement_form.expected_proof_form() != proof_form {
            return Err(ClaimStagePortValidationError::StatementProofMismatch);
        }
        if params.wrapped_credential_envelope.form_descriptor() != statement_form.envelope_form() {
            return Err(ClaimStagePortValidationError::EnvelopeMismatch);
        }
        if params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(ClaimStagePortValidationError::ZeroSettlementTimestamp);
        }
        Ok(Self {
            delivery_statement: params.delivery_statement,
            delivery_proof: params.delivery_proof,
            wrapped_credential_envelope: params.wrapped_credential_envelope,
            entitlement_id: params.entitlement_id,
            new_interval: params.new_interval,
            purpose: params.purpose,
            claimant_parameter_set_digest: params.claimant_parameter_set_digest,
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
        })
    }

    /// Borrows the verified replacement [`DeliveryStatementProduct`].
    #[must_use]
    pub const fn delivery_statement(&self) -> &DeliveryStatementProduct {
        &self.delivery_statement
    }

    /// Borrows the verified replacement [`DeliveryProofProduct`].
    #[must_use]
    pub const fn delivery_proof(&self) -> &DeliveryProofProduct {
        &self.delivery_proof
    }

    /// Borrows the wrapped replacement [`EnvelopeProduct`].
    #[must_use]
    pub const fn wrapped_credential_envelope(&self) -> &EnvelopeProduct {
        &self.wrapped_credential_envelope
    }

    /// Borrows the migrated [`EntitlementId`].
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }

    /// Borrows the strictly post-genesis [`IntervalIndex`].
    #[must_use]
    pub const fn new_interval(&self) -> &IntervalIndex {
        &self.new_interval
    }

    /// Returns the [`DeliveryPurpose`] (`Replacement`).
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        self.purpose
    }

    /// Borrows the target claimant [`ParameterSetDigest`].
    #[must_use]
    pub const fn claimant_parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.claimant_parameter_set_digest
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

    /// Projects [`ClaimStageOutputFormDescriptor::MigratedCredential`] without decoding payload bytes.
    #[must_use]
    pub const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor {
        ClaimStageOutputFormDescriptor::MigratedCredential {
            statement_form: self.delivery_statement.form_descriptor(),
            proof_form: self.delivery_proof.form_descriptor(),
            envelope_form: self.wrapped_credential_envelope.form_descriptor(),
            entitlement_form: self.entitlement_id.form_descriptor(),
            interval_form: self.new_interval.form_descriptor(),
            purpose: self.purpose,
        }
    }
}

impl RetiredParameterSetOutput {
    /// Validates `LC-09` and `CD-06` zero-live-entitlement parameter-set retirement output invariants.
    pub fn try_new(
        params: RetiredParameterSetOutputConstructorParams,
    ) -> RetiredParameterSetOutputReturn {
        if params.lifecycle_action != ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements {
            return Err(
                ClaimStagePortValidationError::InvalidRetirementLifecycleAction {
                    actual_action: params.lifecycle_action,
                },
            );
        }
        if params.remaining_live_entitlement_count != 0 {
            return Err(
                ClaimStagePortValidationError::NonZeroRemainingLiveEntitlements {
                    remaining_live_entitlement_count: params.remaining_live_entitlement_count,
                },
            );
        }
        if params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(ClaimStagePortValidationError::ZeroSettlementTimestamp);
        }
        Ok(Self {
            retired_parameter_set_digest: params.retired_parameter_set_digest,
            lifecycle_action: params.lifecycle_action,
            remaining_live_entitlement_count: params.remaining_live_entitlement_count,
            execution_scope: params.execution_scope,
            custody_mode: params.custody_mode,
            outcome_record_version: params.outcome_record_version,
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
        })
    }

    /// Borrows the retired [`ParameterSetDigest`].
    #[must_use]
    pub const fn retired_parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.retired_parameter_set_digest
    }

    /// Returns the [`ParameterSetLifecycleAction`].
    #[must_use]
    pub const fn lifecycle_action(&self) -> ParameterSetLifecycleAction {
        self.lifecycle_action
    }

    /// Returns the verified `0` remaining live entitlement count.
    #[must_use]
    pub const fn remaining_live_entitlement_count(&self) -> u64 {
        self.remaining_live_entitlement_count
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

    /// Projects [`ClaimStageOutputFormDescriptor::RetiredParameterSet`] without decoding payload bytes.
    #[must_use]
    pub const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor {
        ClaimStageOutputFormDescriptor::RetiredParameterSet {
            parameter_set_digest_form: self.retired_parameter_set_digest.form_descriptor(),
            lifecycle_action: self.lifecycle_action,
            execution_scope: self.execution_scope,
            custody_mode: self.custody_mode,
            outcome_record_version: self.outcome_record_version,
        }
    }
}

impl ClaimStageOutput {
    /// Returns the closed [`ClaimStageOperation`] corresponding to `self`.
    #[must_use]
    pub const fn operation(&self) -> ClaimStageOperation {
        match self {
            Self::ClaimEscrow(_) => ClaimStageOperation::ClaimEscrow,
            Self::AddSidecar(_) => ClaimStageOperation::AddSidecar,
            Self::PublishSuccessor(_) => ClaimStageOperation::PublishSuccessor,
            Self::ReplaceCredential(_) => ClaimStageOperation::ReplaceCredential,
            Self::RetireParameterSet(_) => ClaimStageOperation::RetireParameterSet,
        }
    }

    /// Projects exact `BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>` without decoding payload bytes.
    #[must_use]
    pub fn output_slot_forms(
        &self,
    ) -> BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor> {
        match self {
            Self::ClaimEscrow(inner) => inner.output_slot_forms(),
            Self::AddSidecar(inner) => BTreeMap::from([(
                ClaimStageOutputSlot::AddedSidecar,
                inner.output_form_descriptor(),
            )]),
            Self::PublishSuccessor(inner) => BTreeMap::from([(
                ClaimStageOutputSlot::SuccessorHashCard,
                inner.output_form_descriptor(),
            )]),
            Self::ReplaceCredential(inner) => BTreeMap::from([(
                ClaimStageOutputSlot::MigratedCredential,
                inner.output_form_descriptor(),
            )]),
            Self::RetireParameterSet(inner) => BTreeMap::from([(
                ClaimStageOutputSlot::RetiredParameterSet,
                inner.output_form_descriptor(),
            )]),
        }
    }
}

impl ClaimStageSettlementObservation {
    /// Projects the closed [`ClaimStageObservationKind`] matching `self`.
    #[must_use]
    pub const fn kind(&self) -> ClaimStageObservationKind {
        match self {
            Self::Unrecorded => ClaimStageObservationKind::Unrecorded,
            Self::SettledOutput(_) => ClaimStageObservationKind::SettledOutput,
            Self::RefusedOutcome(_) => ClaimStageObservationKind::RefusedOutcome,
        }
    }
}
