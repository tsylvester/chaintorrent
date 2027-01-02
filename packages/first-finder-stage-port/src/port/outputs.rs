//! Validated constructors, read-only accessors, and output-form projections for [`ForegroundCasServedOutput`], [`BootstrapCompletedOutput`], [`BootstrapCheckpointRecordedOutput`], and [`FirstFinderStageOutput`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, OutputSlotCustodyMode, SettlementOutcomeEnvelope,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    DeploymentId, IntervalIndex, IntervalIndexFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::merkle_commitment::MerkleRootProduct;
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use crate::declaration::{
    FirstFinderCheckpointKind, FirstFinderEscrowHandoverState, FirstFinderEscrowRaceDisposition,
    FirstFinderStageOutputForm, OpaqueContentMediaType,
};

use super::inputs_foreground_and_bootstrap::{
    validate_bootstrap_root_pair, validate_universal_plaintext_root, validate_upstream_package_key,
};
use super::inputs_registration::validate_uniform_locators;
use super::interface_error::FirstFinderStagePortValidationError;
use super::interface_identifiers::FirstFinderStageOutputKind;
use super::interface_outputs_and_port::{
    BootstrapCheckpointRecordedOutput, BootstrapCheckpointRecordedOutputConstructorParams,
    BootstrapCheckpointRecordedOutputReturn, BootstrapCompletedOutput,
    BootstrapCompletedOutputConstructorParams, BootstrapCompletedOutputReturn,
    FirstFinderStageOutput, FirstFinderValidatedCheckpointRecordedOutputParams,
    ForegroundCasServedOutput, ForegroundCasServedOutputConstructorParams,
    ForegroundCasServedOutputReturn,
};

impl ForegroundCasServedOutput {
    /// Validates and constructs a [`ForegroundCasServedOutput`] (`FF-01`, `FF-02`).
    pub fn try_new(
        params: ForegroundCasServedOutputConstructorParams,
    ) -> ForegroundCasServedOutputReturn {
        validate_upstream_package_key(&params.upstream_package_key)?;
        let _codec = validate_universal_plaintext_root(&params.plaintext_root)?;
        if !params.served_before_background_bootstrap {
            return Err(
                FirstFinderStagePortValidationError::ForegroundServeMustPrecedeBackgroundBootstrap,
            );
        }
        Ok(Self {
            upstream_package_key: params.upstream_package_key,
            plaintext_root: params.plaintext_root,
            upstream_attestation_presence: params.upstream_attestation_presence,
            committed_content_object_bytes: params.committed_content_object_bytes,
            media_type: params.media_type,
            served_before_background_bootstrap: params.served_before_background_bootstrap,
        })
    }

    /// Borrows the validated opaque upstream package alias key.
    #[must_use]
    pub fn upstream_package_key(&self) -> &str {
        self.upstream_package_key.as_str()
    }

    /// Borrows the universal plaintext Merkle root product.
    #[must_use]
    pub const fn plaintext_root(&self) -> &MerkleRootProduct {
        &self.plaintext_root
    }

    /// Returns the upstream attestation presence classification.
    #[must_use]
    pub const fn upstream_attestation_presence(&self) -> UpstreamAttestationPresence {
        self.upstream_attestation_presence
    }

    /// Returns the committed logical `u64` Content Object byte length (`0`-byte objects valid).
    #[must_use]
    pub const fn committed_content_object_bytes(&self) -> u64 {
        self.committed_content_object_bytes
    }

    /// Borrows the optional bounded opaque RFC 6838 `media_type` pass-through descriptor.
    #[must_use]
    pub const fn media_type(&self) -> Option<&OpaqueContentMediaType> {
        self.media_type.as_ref()
    }

    /// Returns `true`, certifying foreground serving preceded background bootstrap completion.
    #[must_use]
    pub const fn served_before_background_bootstrap(&self) -> bool {
        self.served_before_background_bootstrap
    }

    /// Projects [`FirstFinderStageOutputForm::ForegroundCasServed`].
    #[must_use]
    pub const fn output_form(&self) -> FirstFinderStageOutputForm {
        FirstFinderStageOutputForm::ForegroundCasServed {
            plaintext_root_form: self.plaintext_root.form(),
            upstream_attestation_presence: self.upstream_attestation_presence,
        }
    }
}

impl BootstrapCompletedOutput {
    /// Validates and constructs a [`BootstrapCompletedOutput`] (`FF-04` to `FF-08`, `CR-05`).
    pub fn try_new(
        params: BootstrapCompletedOutputConstructorParams,
    ) -> BootstrapCompletedOutputReturn {
        let expected_form = params
            .deployment_id
            .form_descriptor()
            .single_use_form_descriptor();
        let receipt = params.deployment_id_commit_receipt;
        let admitted_commit_mode = match receipt.commit_mode {
            SingleUseCommitMode::DurableStoreCustody | SingleUseCommitMode::OutputEmission => true,
            SingleUseCommitMode::HolderAssistedGrantEmission => false,
        };
        if receipt.form_descriptor != expected_form || !admitted_commit_mode {
            return Err(
                FirstFinderStagePortValidationError::InvalidDeploymentIdCommitReceipt {
                    expected_form,
                    actual_form: receipt.form_descriptor,
                    commit_mode: receipt.commit_mode,
                },
            );
        }

        let hash_card_form = params.hash_card.form_descriptor();
        if hash_card_form != DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic {
            return Err(FirstFinderStagePortValidationError::NonEscrowHashCard {
                actual_form: hash_card_form,
            });
        }

        let ciphertext_scheme =
            validate_bootstrap_root_pair(&params.ciphertext_root, &params.sidecar_root)?;
        let ciphertext_locator_form = validate_uniform_locators(
            &params.ciphertext_locators,
            SwarmLocatorScope::DeploymentCiphertext,
            Some(ciphertext_scheme),
        )?;
        let sidecar_locator_form = validate_uniform_locators(
            &params.sidecar_locators,
            SwarmLocatorScope::DeploymentSidecar,
            Some(ciphertext_scheme),
        )?;

        let interval_form = params.self_grant_interval.form_descriptor();
        if interval_form != IntervalIndexFormDescriptor::GenesisZero {
            return Err(
                FirstFinderStagePortValidationError::NonGenesisSelfGrantInterval {
                    actual_form: interval_form,
                },
            );
        }

        if params.race_disposition == FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved
            && params.handover_state == FirstFinderEscrowHandoverState::RetainedAwaitingClaim
        {
            return Err(FirstFinderStagePortValidationError::RaceLoserCannotRetainIssuanceSecret);
        }
        if params.loser_material_zeroized
            != params
                .race_disposition
                .requires_loser_material_zeroization()
        {
            return Err(FirstFinderStagePortValidationError::RaceLoserRequiresMaterialZeroization);
        }
        if params.race_disposition == FirstFinderEscrowRaceDisposition::CanonicalWinner
            && (!params.persistent_seeding_active || !params.self_grant_settled)
        {
            return Err(
                FirstFinderStagePortValidationError::CanonicalWinnerRequiresSeedingAndSelfGrant,
            );
        }

        Ok(Self {
            deployment_id: params.deployment_id,
            deployment_id_commit_receipt: receipt,
            hash_card: params.hash_card,
            ciphertext_root: params.ciphertext_root,
            sidecar_root: params.sidecar_root,
            ciphertext_locators: params.ciphertext_locators,
            sidecar_locators: params.sidecar_locators,
            ciphertext_locator_form,
            sidecar_locator_form,
            self_grant_envelope: params.self_grant_envelope,
            self_grant_interval: params.self_grant_interval,
            race_disposition: params.race_disposition,
            handover_state: params.handover_state,
            persistent_seeding_active: params.persistent_seeding_active,
            self_grant_settled: params.self_grant_settled,
            loser_material_zeroized: params.loser_material_zeroized,
        })
    }

    /// Borrows the committed deployment identifier.
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Returns the single-use deployment ID commit receipt.
    #[must_use]
    pub const fn deployment_id_commit_receipt(&self) -> SingleUseCommitReceipt {
        self.deployment_id_commit_receipt
    }

    /// Borrows the public First Finder escrow hash card.
    #[must_use]
    pub const fn hash_card(&self) -> &DeploymentHashCardProduct {
        &self.hash_card
    }

    /// Borrows the ciphertext Merkle root product.
    #[must_use]
    pub const fn ciphertext_root(&self) -> &MerkleRootProduct {
        &self.ciphertext_root
    }

    /// Borrows the sidecar Merkle root product.
    #[must_use]
    pub const fn sidecar_root(&self) -> &MerkleRootProduct {
        &self.sidecar_root
    }

    /// Borrows the validated ciphertext swarm locators.
    #[must_use]
    pub fn ciphertext_locators(&self) -> &[SwarmLocatorProduct] {
        self.ciphertext_locators.as_slice()
    }

    /// Borrows the validated sidecar swarm locators.
    #[must_use]
    pub fn sidecar_locators(&self) -> &[SwarmLocatorProduct] {
        self.sidecar_locators.as_slice()
    }

    /// Borrows the self-grant credential envelope.
    #[must_use]
    pub const fn self_grant_envelope(&self) -> &EnvelopeProduct {
        &self.self_grant_envelope
    }

    /// Borrows the self-grant genesis interval.
    #[must_use]
    pub const fn self_grant_interval(&self) -> &IntervalIndex {
        &self.self_grant_interval
    }

    /// Returns the runtime escrow race disposition.
    #[must_use]
    pub const fn race_disposition(&self) -> FirstFinderEscrowRaceDisposition {
        self.race_disposition
    }

    /// Returns the runtime escrow issuance-secret handover state.
    #[must_use]
    pub const fn handover_state(&self) -> FirstFinderEscrowHandoverState {
        self.handover_state
    }

    /// Returns whether persistent seeding of ciphertext and sidecar is active.
    #[must_use]
    pub const fn persistent_seeding_active(&self) -> bool {
        self.persistent_seeding_active
    }

    /// Returns whether the First Finder self-grant mint settled.
    #[must_use]
    pub const fn self_grant_settled(&self) -> bool {
        self.self_grant_settled
    }

    /// Returns whether race-loser private material was zeroized.
    #[must_use]
    pub const fn loser_material_zeroized(&self) -> bool {
        self.loser_material_zeroized
    }

    /// Projects [`FirstFinderStageOutputForm::BootstrapCompleted`].
    #[must_use]
    pub const fn output_form(&self) -> FirstFinderStageOutputForm {
        FirstFinderStageOutputForm::BootstrapCompleted {
            deployment_id_form: self.deployment_id.form_descriptor(),
            hash_card_form: self.hash_card.form_descriptor(),
            ciphertext_root_form: self.ciphertext_root.form(),
            sidecar_root_form: self.sidecar_root.form(),
            ciphertext_locator_form: self.ciphertext_locator_form,
            sidecar_locator_form: self.sidecar_locator_form,
            self_grant_envelope_form: self.self_grant_envelope.form_descriptor(),
            self_grant_interval_form: self.self_grant_interval.form_descriptor(),
        }
    }
}

impl BootstrapCheckpointRecordedOutput {
    /// Infallibly constructs a lease-fenced checkpoint output taking `fencing_token` directly from `settlement_envelope` with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: FirstFinderValidatedCheckpointRecordedOutputParams) -> Self {
        let fencing_token = params.settlement_envelope.fencing_token();
        Self {
            idempotency_key: params.idempotency_key,
            fencing_token,
            checkpoint_kind: params.checkpoint_kind,
            settlement_envelope: params.settlement_envelope,
            output_slot_custody_mode: params.output_slot_custody_mode,
        }
    }

    /// Validates that `settlement_envelope.fencing_token() == params.fencing_token` and delegates to [`Self::from_validated`].
    pub fn try_new(
        params: BootstrapCheckpointRecordedOutputConstructorParams,
    ) -> BootstrapCheckpointRecordedOutputReturn {
        let envelope_token = params.settlement_envelope.fencing_token();
        if envelope_token != params.fencing_token {
            return Err(
                FirstFinderStagePortValidationError::CheckpointFencingTokenDisagreement {
                    expected_token: params.fencing_token,
                    envelope_token,
                },
            );
        }
        Ok(Self::from_validated(
            FirstFinderValidatedCheckpointRecordedOutputParams {
                idempotency_key: params.idempotency_key,
                checkpoint_kind: params.checkpoint_kind,
                settlement_envelope: params.settlement_envelope,
                output_slot_custody_mode: params.output_slot_custody_mode,
            },
        ))
    }

    /// Returns the narrowed non-`SagaRun` execution idempotency key.
    #[must_use]
    pub const fn idempotency_key(&self) -> ExecutionStageIdempotencyKey {
        self.idempotency_key
    }

    /// Returns the authoritative lease [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// Returns the recorded runtime [`FirstFinderCheckpointKind`].
    #[must_use]
    pub const fn checkpoint_kind(&self) -> FirstFinderCheckpointKind {
        self.checkpoint_kind
    }

    /// Borrows the data-only lease-fenced [`SettlementOutcomeEnvelope`].
    #[must_use]
    pub const fn settlement_envelope(&self) -> &SettlementOutcomeEnvelope {
        &self.settlement_envelope
    }

    /// Returns the durable [`OutputSlotCustodyMode`].
    #[must_use]
    pub const fn output_slot_custody_mode(&self) -> OutputSlotCustodyMode {
        self.output_slot_custody_mode
    }

    /// Projects [`FirstFinderStageOutputForm::BootstrapCheckpointRecorded`].
    #[must_use]
    pub const fn output_form(&self) -> FirstFinderStageOutputForm {
        FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
            outcome_record_version: self.settlement_envelope.record_version(),
            idempotency_scope: self.idempotency_key.execution_scope_kind(),
            output_slot_custody_mode: self.output_slot_custody_mode,
        }
    }
}

impl FirstFinderStageOutput {
    /// Projects the closed [`FirstFinderStageOutputKind`] for `self`.
    #[must_use]
    pub const fn kind(&self) -> FirstFinderStageOutputKind {
        match self {
            Self::ForegroundCasServed(_) => FirstFinderStageOutputKind::ForegroundCasServed,
            Self::BootstrapCompleted(_) => FirstFinderStageOutputKind::BootstrapCompleted,
            Self::BootstrapCheckpointRecorded(_) => {
                FirstFinderStageOutputKind::BootstrapCheckpointRecorded
            }
        }
    }

    /// Projects the closed [`FirstFinderStageOutputForm`] matching [`crate::declaration`].
    #[must_use]
    pub const fn output_form(&self) -> FirstFinderStageOutputForm {
        match self {
            Self::ForegroundCasServed(output) => output.output_form(),
            Self::BootstrapCompleted(output) => output.output_form(),
            Self::BootstrapCheckpointRecorded(output) => output.output_form(),
        }
    }
}
