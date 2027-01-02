//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`ForegroundCasServedOutput`], [`BootstrapCompletedOutput`], and [`BootstrapCheckpointRecordedOutput`] and their constructor params in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, OutputSlotCustodyMode, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardProduct, UpstreamAttestationPresence, build_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    build_deployment_id, build_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    build_envelope_product,
};
use protocol_products::merkle_commitment::MerkleRootProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use crate::declaration::{
    FirstFinderCheckpointKind, FirstFinderEscrowHandoverState, FirstFinderEscrowRaceDisposition,
    OpaqueContentMediaType,
};

use super::interface::{
    BootstrapCheckpointRecordedOutput, BootstrapCheckpointRecordedOutputConstructorParams,
    BootstrapCompletedOutput, BootstrapCompletedOutputConstructorParams,
    FirstFinderValidatedCheckpointRecordedOutputParams, ForegroundCasServedOutput,
    ForegroundCasServedOutputConstructorParams,
};
use super::mock_inputs::{
    DEFAULT_CONTENT_OBJECT_BYTES, DEFAULT_UPSTREAM_PACKAGE_KEY, build_default_ciphertext_root,
    build_default_plaintext_root, build_default_sidecar_root,
};
use super::mock_registration_and_durable::{
    build_default_ciphertext_locator, build_default_sidecar_locator,
};

/// Optional field overrides for [`build_foreground_cas_served_output_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForegroundCasServedOutputConstructorParamsOverrides {
    /// Optional replacement opaque upstream package alias key.
    pub upstream_package_key: Option<String>,
    /// Optional replacement universal plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement upstream attestation presence classification.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement committed logical `u64` Content Object byte length (`0`-byte valid).
    pub committed_content_object_bytes: Option<u64>,
    /// Optional replacement optional bounded opaque RFC 6838 `media_type` descriptor.
    pub media_type: Option<Option<OpaqueContentMediaType>>,
    /// Optional replacement foreground-before-bootstrap certification flag.
    pub served_before_background_bootstrap: Option<bool>,
}

/// Optional field overrides for [`build_foreground_cas_served_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForegroundCasServedOutputOverrides {
    /// Optional replacement opaque upstream package alias key.
    pub upstream_package_key: Option<String>,
    /// Optional replacement universal plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement upstream attestation presence classification.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement committed logical `u64` Content Object byte length (`0`-byte valid).
    pub committed_content_object_bytes: Option<u64>,
    /// Optional replacement optional bounded opaque RFC 6838 `media_type` descriptor.
    pub media_type: Option<Option<OpaqueContentMediaType>>,
    /// Optional replacement foreground-before-bootstrap certification flag.
    pub served_before_background_bootstrap: Option<bool>,
}

/// Builds valid [`ForegroundCasServedOutputConstructorParams`].
#[must_use]
pub fn build_foreground_cas_served_output_constructor_params(
    overrides: ForegroundCasServedOutputConstructorParamsOverrides,
) -> ForegroundCasServedOutputConstructorParams {
    ForegroundCasServedOutputConstructorParams {
        upstream_package_key: overrides
            .upstream_package_key
            .unwrap_or_else(|| DEFAULT_UPSTREAM_PACKAGE_KEY.to_owned()),
        plaintext_root: overrides
            .plaintext_root
            .unwrap_or_else(build_default_plaintext_root),
        upstream_attestation_presence: overrides
            .upstream_attestation_presence
            .unwrap_or(UpstreamAttestationPresence::SignedSourceStatement),
        committed_content_object_bytes: overrides
            .committed_content_object_bytes
            .unwrap_or(DEFAULT_CONTENT_OBJECT_BYTES),
        media_type: overrides.media_type.unwrap_or(None),
        served_before_background_bootstrap: overrides
            .served_before_background_bootstrap
            .unwrap_or(true),
    }
}

/// Builds a real validated [`ForegroundCasServedOutput`] via [`ForegroundCasServedOutput::try_new`].
#[must_use]
pub fn build_foreground_cas_served_output(
    overrides: ForegroundCasServedOutputOverrides,
) -> ForegroundCasServedOutput {
    ForegroundCasServedOutput::try_new(build_foreground_cas_served_output_constructor_params(
        ForegroundCasServedOutputConstructorParamsOverrides {
            upstream_package_key: overrides.upstream_package_key,
            plaintext_root: overrides.plaintext_root,
            upstream_attestation_presence: overrides.upstream_attestation_presence,
            committed_content_object_bytes: overrides.committed_content_object_bytes,
            media_type: overrides.media_type,
            served_before_background_bootstrap: overrides.served_before_background_bootstrap,
        },
    ))
    .expect("built ForegroundCasServedOutputConstructorParams satisfy foreground serve invariants")
}

/// Optional field overrides for [`build_bootstrap_completed_output_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapCompletedOutputConstructorParamsOverrides {
    /// Optional replacement committed deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement single-use deployment ID commit receipt.
    pub deployment_id_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement escrow hash-card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement ciphertext Merkle root product.
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement self-grant credential envelope.
    pub self_grant_envelope: Option<EnvelopeProduct>,
    /// Optional replacement self-grant genesis interval.
    pub self_grant_interval: Option<IntervalIndex>,
    /// Optional replacement runtime escrow race disposition.
    pub race_disposition: Option<FirstFinderEscrowRaceDisposition>,
    /// Optional replacement runtime escrow handover state.
    pub handover_state: Option<FirstFinderEscrowHandoverState>,
    /// Optional replacement persistent-seeding status flag.
    pub persistent_seeding_active: Option<bool>,
    /// Optional replacement self-grant settled status flag.
    pub self_grant_settled: Option<bool>,
    /// Optional replacement loser-material zeroization status flag.
    pub loser_material_zeroized: Option<bool>,
}

/// Optional field overrides for [`build_bootstrap_completed_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapCompletedOutputOverrides {
    /// Optional replacement committed deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement single-use deployment ID commit receipt.
    pub deployment_id_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement escrow hash-card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement ciphertext Merkle root product.
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement self-grant credential envelope.
    pub self_grant_envelope: Option<EnvelopeProduct>,
    /// Optional replacement self-grant genesis interval.
    pub self_grant_interval: Option<IntervalIndex>,
    /// Optional replacement runtime escrow race disposition.
    pub race_disposition: Option<FirstFinderEscrowRaceDisposition>,
    /// Optional replacement runtime escrow handover state.
    pub handover_state: Option<FirstFinderEscrowHandoverState>,
    /// Optional replacement persistent-seeding status flag.
    pub persistent_seeding_active: Option<bool>,
    /// Optional replacement self-grant settled status flag.
    pub self_grant_settled: Option<bool>,
    /// Optional replacement loser-material zeroization status flag.
    pub loser_material_zeroized: Option<bool>,
}

/// Builds valid [`BootstrapCompletedOutputConstructorParams`].
#[must_use]
pub fn build_bootstrap_completed_output_constructor_params(
    overrides: BootstrapCompletedOutputConstructorParamsOverrides,
) -> BootstrapCompletedOutputConstructorParams {
    let deployment_id = overrides.deployment_id.unwrap_or_else(|| {
        build_deployment_id(DeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            ..DeploymentIdConstructorParamsOverrides::default()
        })
    });
    let race_disposition = overrides
        .race_disposition
        .unwrap_or(FirstFinderEscrowRaceDisposition::CanonicalWinner);
    let handover_state = overrides.handover_state.unwrap_or(match race_disposition {
        FirstFinderEscrowRaceDisposition::CanonicalWinner => {
            FirstFinderEscrowHandoverState::RetainedAwaitingClaim
        }
        FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved => {
            FirstFinderEscrowHandoverState::HandoverAcknowledgedErased
        }
    });
    let loser_material_zeroized = overrides
        .loser_material_zeroized
        .unwrap_or(race_disposition.requires_loser_material_zeroization());
    let deployment_id_commit_receipt =
        overrides.deployment_id_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(deployment_id.form_descriptor().single_use_form_descriptor()),
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            })
        });
    BootstrapCompletedOutputConstructorParams {
        deployment_id,
        deployment_id_commit_receipt,
        hash_card: overrides.hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                ..DeploymentHashCardConstructorParamsOverrides::default()
            })
        }),
        ciphertext_root: overrides
            .ciphertext_root
            .unwrap_or_else(build_default_ciphertext_root),
        sidecar_root: overrides
            .sidecar_root
            .unwrap_or_else(build_default_sidecar_root),
        ciphertext_locators: overrides
            .ciphertext_locators
            .unwrap_or_else(|| vec![build_default_ciphertext_locator()]),
        sidecar_locators: overrides
            .sidecar_locators
            .unwrap_or_else(|| vec![build_default_sidecar_locator()]),
        self_grant_envelope: overrides.self_grant_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                ..EnvelopeProductConstructorParamsOverrides::default()
            })
        }),
        self_grant_interval: overrides.self_grant_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                ..IntervalIndexConstructorParamsOverrides::default()
            })
        }),
        race_disposition,
        handover_state,
        persistent_seeding_active: overrides.persistent_seeding_active.unwrap_or(true),
        self_grant_settled: overrides.self_grant_settled.unwrap_or(true),
        loser_material_zeroized,
    }
}

/// Builds a real validated [`BootstrapCompletedOutput`] via [`BootstrapCompletedOutput::try_new`].
#[must_use]
pub fn build_bootstrap_completed_output(
    overrides: BootstrapCompletedOutputOverrides,
) -> BootstrapCompletedOutput {
    BootstrapCompletedOutput::try_new(build_bootstrap_completed_output_constructor_params(
        BootstrapCompletedOutputConstructorParamsOverrides {
            deployment_id: overrides.deployment_id,
            deployment_id_commit_receipt: overrides.deployment_id_commit_receipt,
            hash_card: overrides.hash_card,
            ciphertext_root: overrides.ciphertext_root,
            sidecar_root: overrides.sidecar_root,
            ciphertext_locators: overrides.ciphertext_locators,
            sidecar_locators: overrides.sidecar_locators,
            self_grant_envelope: overrides.self_grant_envelope,
            self_grant_interval: overrides.self_grant_interval,
            race_disposition: overrides.race_disposition,
            handover_state: overrides.handover_state,
            persistent_seeding_active: overrides.persistent_seeding_active,
            self_grant_settled: overrides.self_grant_settled,
            loser_material_zeroized: overrides.loser_material_zeroized,
        },
    ))
    .expect(
        "built BootstrapCompletedOutputConstructorParams satisfy bootstrap completion invariants",
    )
}

/// Optional field overrides for [`build_first_finder_validated_checkpoint_recorded_output_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderValidatedCheckpointRecordedOutputParamsOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement runtime checkpoint kind.
    pub checkpoint_kind: Option<FirstFinderCheckpointKind>,
    /// Optional replacement data-only settlement outcome envelope.
    pub settlement_envelope: Option<SettlementOutcomeEnvelope>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Builds valid [`FirstFinderValidatedCheckpointRecordedOutputParams`].
#[must_use]
pub fn build_first_finder_validated_checkpoint_recorded_output_params(
    overrides: FirstFinderValidatedCheckpointRecordedOutputParamsOverrides,
) -> FirstFinderValidatedCheckpointRecordedOutputParams {
    FirstFinderValidatedCheckpointRecordedOutputParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        checkpoint_kind: overrides
            .checkpoint_kind
            .unwrap_or(FirstFinderCheckpointKind::DeploymentIdAllocated),
        settlement_envelope: overrides.settlement_envelope.unwrap_or_else(|| {
            build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
            )
        }),
        output_slot_custody_mode: overrides
            .output_slot_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
    }
}

/// Optional field overrides for [`build_bootstrap_checkpoint_recorded_output_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapCheckpointRecordedOutputConstructorParamsOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement expected lease fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement runtime checkpoint kind.
    pub checkpoint_kind: Option<FirstFinderCheckpointKind>,
    /// Optional replacement data-only settlement outcome envelope.
    pub settlement_envelope: Option<SettlementOutcomeEnvelope>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Optional field overrides for [`build_bootstrap_checkpoint_recorded_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapCheckpointRecordedOutputOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement expected lease fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement runtime checkpoint kind.
    pub checkpoint_kind: Option<FirstFinderCheckpointKind>,
    /// Optional replacement data-only settlement outcome envelope.
    pub settlement_envelope: Option<SettlementOutcomeEnvelope>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Builds valid [`BootstrapCheckpointRecordedOutputConstructorParams`].
#[must_use]
pub fn build_bootstrap_checkpoint_recorded_output_constructor_params(
    overrides: BootstrapCheckpointRecordedOutputConstructorParamsOverrides,
) -> BootstrapCheckpointRecordedOutputConstructorParams {
    let settlement_envelope = overrides.settlement_envelope.unwrap_or_else(|| {
        build_settlement_outcome_envelope(
            SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
        )
    });
    let fencing_token = overrides
        .fencing_token
        .unwrap_or_else(|| settlement_envelope.fencing_token());
    BootstrapCheckpointRecordedOutputConstructorParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        fencing_token,
        checkpoint_kind: overrides
            .checkpoint_kind
            .unwrap_or(FirstFinderCheckpointKind::DeploymentIdAllocated),
        settlement_envelope,
        output_slot_custody_mode: overrides
            .output_slot_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
    }
}

/// Builds a real validated [`BootstrapCheckpointRecordedOutput`] via [`BootstrapCheckpointRecordedOutput::try_new`].
#[must_use]
pub fn build_bootstrap_checkpoint_recorded_output(
    overrides: BootstrapCheckpointRecordedOutputOverrides,
) -> BootstrapCheckpointRecordedOutput {
    BootstrapCheckpointRecordedOutput::try_new(
        build_bootstrap_checkpoint_recorded_output_constructor_params(
            BootstrapCheckpointRecordedOutputConstructorParamsOverrides {
                idempotency_key: overrides.idempotency_key,
                fencing_token: overrides.fencing_token,
                checkpoint_kind: overrides.checkpoint_kind,
                settlement_envelope: overrides.settlement_envelope,
                output_slot_custody_mode: overrides.output_slot_custody_mode,
            },
        ),
    )
    .expect(
        "built BootstrapCheckpointRecordedOutputConstructorParams satisfy lease fencing invariants",
    )
}
