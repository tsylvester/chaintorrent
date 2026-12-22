//! Validated constructors, accessors, move destructuring, and infallible unconsumed-input recovery for [`FirstFinderDurableBootstrapInput`], [`FirstFinderStageResumeByKeyInput`], [`FirstFinderStageInvocationEnvelope`], and [`FirstFinderStagePortPayload`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRootForm};

use crate::declaration::FirstFinderCheckpointKind;
use crate::error::{
    DeploymentIdAllocationUnconsumedInputs, FirstFinderStageUnconsumedInputs,
    FirstFinderValidatedUnconsumedInputsParams,
};

use super::interface_error::FirstFinderStagePortValidationError;
use super::interface_identifiers::FirstFinderStageInvocationKind;
use super::interface_inputs::{
    DeploymentBootstrapInput, EscrowKemAndDeliveryInput, FirstFinderDurableBootstrapInput,
    FirstFinderDurableBootstrapInputConstructorParams, FirstFinderDurableBootstrapInputParts,
    FirstFinderDurableBootstrapInputReturn, FirstFinderStageInvocationEnvelope,
    FirstFinderStagePortPayload, FirstFinderStagePortPayloadParams,
    FirstFinderStagePortPayloadParts, FirstFinderStageResumeByKeyInput,
    FirstFinderStageResumeByKeyInputParams, ForegroundIngestInput, RegistrationAndSeedingInput,
};

impl FirstFinderDurableBootstrapInput {
    /// Enforces cross-slot group-count, counter-layout, and commitment-scheme agreement across all four validated slots.
    pub fn try_new(
        params: FirstFinderDurableBootstrapInputConstructorParams,
    ) -> FirstFinderDurableBootstrapInputReturn {
        let deployment_group_count = params.deployment_bootstrap.piece_group_keys().len();
        let sidecar_group_count = params.escrow_kem_and_delivery.sidecar_entries().len();
        if deployment_group_count != sidecar_group_count {
            return Err(
                FirstFinderStagePortValidationError::CrossSlotGroupCountDisagreement {
                    deployment_group_count,
                    sidecar_group_count,
                },
            );
        }

        let deployment_layout = params
            .deployment_bootstrap
            .piece_geometry()
            .form()
            .counter_layout();
        let sidecar_layout = params
            .escrow_kem_and_delivery
            .form_descriptor()
            .wrapped_piece_group_key_form()
            .counter_layout();
        if deployment_layout != sidecar_layout {
            return Err(
                FirstFinderStagePortValidationError::CrossSlotCounterLayoutDisagreement {
                    deployment_layout,
                    sidecar_layout,
                },
            );
        }

        let deployment_scheme = match params.deployment_bootstrap.ciphertext_root().form() {
            MerkleRootForm::Ciphertext { scheme_id, .. } => scheme_id,
            actual_form @ (MerkleRootForm::PlaintextPublic { .. }
            | MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. }) => {
                return Err(
                    FirstFinderStagePortValidationError::InvalidBootstrapMerkleRoot {
                        expected_role: MerkleObjectRole::Ciphertext,
                        actual_form,
                    },
                );
            }
        };
        let locator_scheme = params
            .registration_and_seeding
            .form_descriptor()
            .ciphertext_locator_form()
            .scheme_id();
        if deployment_scheme != locator_scheme {
            return Err(
                FirstFinderStagePortValidationError::CrossSlotCommitmentSchemeDisagreement {
                    deployment_scheme,
                    locator_scheme,
                },
            );
        }

        Ok(Self {
            foreground_ingest: params.foreground_ingest,
            deployment_bootstrap: params.deployment_bootstrap,
            escrow_kem_and_delivery: params.escrow_kem_and_delivery,
            registration_and_seeding: params.registration_and_seeding,
        })
    }

    /// Borrows the validated foreground ingest slot input.
    #[must_use]
    pub const fn foreground_ingest(&self) -> &ForegroundIngestInput {
        &self.foreground_ingest
    }

    /// Borrows the validated deployment bootstrap slot input.
    #[must_use]
    pub const fn deployment_bootstrap(&self) -> &DeploymentBootstrapInput {
        &self.deployment_bootstrap
    }

    /// Borrows the validated escrow KEM and delivery slot input.
    #[must_use]
    pub const fn escrow_kem_and_delivery(&self) -> &EscrowKemAndDeliveryInput {
        &self.escrow_kem_and_delivery
    }

    /// Borrows the validated registration and seeding slot input.
    #[must_use]
    pub const fn registration_and_seeding(&self) -> &RegistrationAndSeedingInput {
        &self.registration_and_seeding
    }

    /// Consumes `self` by move and returns all four validated slots inside [`FirstFinderDurableBootstrapInputParts`].
    #[must_use]
    pub fn into_parts(self) -> FirstFinderDurableBootstrapInputParts {
        FirstFinderDurableBootstrapInputParts {
            foreground_ingest: self.foreground_ingest,
            deployment_bootstrap: self.deployment_bootstrap,
            escrow_kem_and_delivery: self.escrow_kem_and_delivery,
            registration_and_seeding: self.registration_and_seeding,
        }
    }

    /// Infallibly moves all eight single-use inputs into [`FirstFinderStageUnconsumedInputs`] for pre-effect refusal recovery with zero runtime validation failure path.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> FirstFinderStageUnconsumedInputs {
        let dep = self.deployment_bootstrap.into_parts();
        let escrow = self.escrow_kem_and_delivery.into_parts();
        let reg = self.registration_and_seeding.into_parts();
        FirstFinderStageUnconsumedInputs::from_validated(
            FirstFinderValidatedUnconsumedInputsParams::DeploymentIdAllocation(Box::new(
                DeploymentIdAllocationUnconsumedInputs {
                    deployment_id_allocation: dep.deployment_id_allocation,
                    payload_cipher_iv: Some(dep.payload_cipher_iv),
                    issuance_secret: Some(escrow.issuance_secret),
                    mint_reissue_witness: Some(escrow.mint_reissue_witness),
                    self_grant_wrap_coins: Some(escrow.self_grant_wrap_coins),
                    piece_group_keys: dep.piece_group_keys.into_bounded(),
                    encapsulated_keys: escrow.encapsulated_keys.into_bounded(),
                    signed_intents: reg.signed_intents.into_bounded(),
                },
            )),
        )
    }
}

impl FirstFinderStageResumeByKeyInput {
    /// Infallibly constructs key-only resume metadata from [`FirstFinderStageResumeByKeyInputParams`] with zero runtime checks.
    #[must_use]
    pub const fn from_validated(params: FirstFinderStageResumeByKeyInputParams) -> Self {
        Self {
            fencing_token: params.fencing_token,
            expected_input_fingerprint: params.expected_input_fingerprint,
            last_observed_checkpoint: params.last_observed_checkpoint,
        }
    }

    /// Returns the optional replacement [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> Option<FencingToken> {
        self.fencing_token
    }

    /// Returns the optional expected [`InputFingerprint`].
    #[must_use]
    pub const fn expected_input_fingerprint(&self) -> Option<InputFingerprint> {
        self.expected_input_fingerprint
    }

    /// Returns the optional last observed [`FirstFinderCheckpointKind`].
    #[must_use]
    pub const fn last_observed_checkpoint(&self) -> Option<FirstFinderCheckpointKind> {
        self.last_observed_checkpoint
    }
}

impl FirstFinderStageInvocationEnvelope {
    /// Projects the closed [`FirstFinderStageInvocationKind`] without inspecting private payload bytes.
    #[must_use]
    pub const fn kind(&self) -> FirstFinderStageInvocationKind {
        match self {
            Self::Fresh(_) => FirstFinderStageInvocationKind::Fresh,
            Self::ResumeByKey(_) => FirstFinderStageInvocationKind::ResumeByKey,
        }
    }
}

impl FirstFinderStagePortPayload {
    /// Infallibly pairs an [`ExecutionStageIdempotencyKey`] with a [`FirstFinderStageInvocationEnvelope`] with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: FirstFinderStagePortPayloadParams) -> Self {
        Self {
            idempotency_key: params.idempotency_key,
            envelope: params.envelope,
        }
    }

    /// Returns the narrowed non-`SagaRun` execution idempotency key.
    #[must_use]
    pub const fn idempotency_key(&self) -> ExecutionStageIdempotencyKey {
        self.idempotency_key
    }

    /// Projects the closed [`FirstFinderStageInvocationKind`] of the carried envelope.
    #[must_use]
    pub const fn invocation_kind(&self) -> FirstFinderStageInvocationKind {
        self.envelope.kind()
    }

    /// Borrows the invocation envelope.
    #[must_use]
    pub const fn envelope(&self) -> &FirstFinderStageInvocationEnvelope {
        &self.envelope
    }

    /// Consumes `self` by move and returns [`FirstFinderStagePortPayloadParts`].
    #[must_use]
    pub fn into_parts(self) -> FirstFinderStagePortPayloadParts {
        FirstFinderStagePortPayloadParts {
            idempotency_key: self.idempotency_key,
            envelope: self.envelope,
        }
    }
}
