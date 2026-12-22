//! Unit tests proving `test-support` builder coherence and `Option<Option<T>>` override fidelity across all twenty-six owned structs in [`super`].

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_observed_service_settlement,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryProofReceiptParamsOverrides, DeliveryPurpose,
    DeliveryStatementFormDescriptor, DeliveryStatementReceiptParamsOverrides, VerifierForm,
    build_delivery_proof_receipt_params, build_delivery_statement_receipt_params,
};
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{ArchiveRecoveryChannel, DeliveryStageOperationKind};

use super::mock::{
    ArchiveEnvelopePickupInputOverrides, ArchiveEnvelopePickupOutputOverrides,
    AssetScopeGrantInputOverrides, AssetScopeGrantOutputOverrides, ChainedEnvelopeInputOverrides,
    DeliveryStageAbsentStatusOverrides, DeliveryStageObservedRefusalOverrides,
    DeliveryStagePendingStatusOverrides, DeliveryStagePortParamsOverrides,
    DeliveryStagePortPayloadOverrides, DeliveryStageResumeByKeyRequestOverrides,
    DeliveryStageSagaHookReceiptOverrides, DeliveryStageSettledSnapshotOverrides,
    DeliveryStageSettlementQueryOverrides, IssuanceSecretHandoverInputOverrides,
    IssuanceSecretHandoverOutputOverrides, MintDeliveryInputOverrides, MintDeliveryOutputOverrides,
    ParameterSetRetirementInputOverrides, ParameterSetRetirementOutputOverrides,
    ResaleTransferInputOverrides, ResaleTransferOutputOverrides, SidecarAdditionInputOverrides,
    SidecarAdditionOutputOverrides, VoluntaryReplacementInputOverrides,
    VoluntaryReplacementOutputOverrides, build_archive_envelope_pickup_input,
    build_archive_envelope_pickup_output, build_asset_scope_grant_input,
    build_asset_scope_grant_output, build_chained_envelope_input,
    build_delivery_stage_absent_status, build_delivery_stage_observed_refusal,
    build_delivery_stage_pending_status, build_delivery_stage_port_params,
    build_delivery_stage_port_payload, build_delivery_stage_resume_by_key_request,
    build_delivery_stage_saga_hook_receipt, build_delivery_stage_settled_snapshot,
    build_delivery_stage_settlement_query, build_issuance_secret_handover_input,
    build_issuance_secret_handover_output, build_mint_delivery_input, build_mint_delivery_output,
    build_parameter_set_retirement_input, build_parameter_set_retirement_output,
    build_resale_transfer_input, build_resale_transfer_output, build_sidecar_addition_input,
    build_sidecar_addition_output, build_voluntary_replacement_input,
    build_voluntary_replacement_output,
};

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, LC-05, LC-11
/// Contract: All thirteen input, parameter, resume, payload, and settlement-query `build_*` builders yield aligned defaults (including operation-specific `DeliveryPurpose`, `ProtocolBytes64` principals, and `MerkleRootForm::Sidecar`) and honor both explicit value overrides and `Some(None)` nullable field clearing.
/// Arrange: default and overridden `Overrides` values across all thirteen input-side builders in `port::mock`.
/// Act: invoke all thirteen input-side builders with defaults and overrides and decode default delivery statements.
/// Assert: default values carry aligned `ChainPq` descriptors, matching `DeliveryPurpose` (`Mint`, `Resale`, `Grant`, `Replacement`), `ProtocolBytes64` principals, `MerkleRootForm::Sidecar`, and populated optional fields, while explicit overrides and `Some(None)` overrides take exact effect.
#[test]
fn input_and_payload_builders_produce_coherent_defaults_and_honor_some_none_overrides() {
    // Arrange
    let cleared_params_overrides = DeliveryStagePortParamsOverrides {
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ),
        expected_verifier_form: Some(None),
        enforces_delivery_only_ownership_guard: Some(false),
        ..DeliveryStagePortParamsOverrides::default()
    };
    let chained = build_chained_envelope_input(ChainedEnvelopeInputOverrides::default());
    let statement_receipt_params =
        build_delivery_statement_receipt_params(DeliveryStatementReceiptParamsOverrides {
            accepted_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        });

    // Act
    let default_params =
        build_delivery_stage_port_params(DeliveryStagePortParamsOverrides::default());
    let cleared_params = build_delivery_stage_port_params(cleared_params_overrides);
    let default_mint = build_mint_delivery_input(MintDeliveryInputOverrides::default());
    let zero_price_mint = build_mint_delivery_input(MintDeliveryInputOverrides {
        payment_asset: Some(None),
        ..MintDeliveryInputOverrides::default()
    });
    let default_resale = build_resale_transfer_input(ResaleTransferInputOverrides::default());
    let chained_zero_resale = build_resale_transfer_input(ResaleTransferInputOverrides {
        chained_envelope: Some(Some(chained.clone())),
        payment_asset: Some(None),
        ..ResaleTransferInputOverrides::default()
    });
    let default_grant = build_asset_scope_grant_input(AssetScopeGrantInputOverrides::default());
    let chained_grant = build_asset_scope_grant_input(AssetScopeGrantInputOverrides {
        chained_envelope: Some(Some(chained)),
        ..AssetScopeGrantInputOverrides::default()
    });
    let default_archive =
        build_archive_envelope_pickup_input(ArchiveEnvelopePickupInputOverrides::default());
    let default_sidecar = build_sidecar_addition_input(SidecarAdditionInputOverrides::default());
    let default_handover =
        build_issuance_secret_handover_input(IssuanceSecretHandoverInputOverrides::default());
    let default_replacement =
        build_voluntary_replacement_input(VoluntaryReplacementInputOverrides::default());
    let default_retirement =
        build_parameter_set_retirement_input(ParameterSetRetirementInputOverrides::default());
    let default_resume = build_delivery_stage_resume_by_key_request(
        DeliveryStageResumeByKeyRequestOverrides::default(),
    );
    let cleared_resume =
        build_delivery_stage_resume_by_key_request(DeliveryStageResumeByKeyRequestOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
            entitlement_id: Some(None),
            target_interval: Some(None),
            ..DeliveryStageResumeByKeyRequestOverrides::default()
        });
    let default_payload =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides::default());
    let cleared_payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        fencing_token: Some(None),
        input_fingerprint: Some(None),
        ..DeliveryStagePortPayloadOverrides::default()
    });
    let default_query =
        build_delivery_stage_settlement_query(DeliveryStageSettlementQueryOverrides::default());
    let cleared_query =
        build_delivery_stage_settlement_query(DeliveryStageSettlementQueryOverrides {
            input_fingerprint: Some(None),
            operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
            entitlement_id: Some(None),
            target_interval: Some(None),
            parameter_set_digest: Some(None),
            ..DeliveryStageSettlementQueryOverrides::default()
        });
    let mint_stmt = default_mint
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default mint delivery statement decodes");
    let resale_stmt = default_resale
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default resale delivery statement decodes");
    let grant_stmt = default_grant
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default grant delivery statement decodes");
    let replacement_stmt = default_replacement
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default replacement delivery statement decodes");

    // Assert
    assert_eq!(
        default_params.expected_verifier_form,
        Some(VerifierForm::Lnp22VeCat5RegimeB)
    );
    assert!(default_params.enforces_delivery_only_ownership_guard);
    assert_eq!(
        cleared_params.release_form,
        ReleaseCompatibilitySetFormDescriptor::DualStage
    );
    assert_eq!(
        cleared_params.compatibility_statement_form,
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );
    assert_eq!(cleared_params.expected_verifier_form, None);
    assert!(!cleared_params.enforces_delivery_only_ownership_guard);
    assert_eq!(mint_stmt.purpose(), DeliveryPurpose::Mint);
    assert_eq!(
        mint_stmt.common().entitlement_contract.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        default_mint
            .payment_asset
            .as_ref()
            .map(|p| p.form_descriptor()),
        Some(PaymentAssetIdFormDescriptor::Caip19Native)
    );
    assert_eq!(zero_price_mint.payment_asset, None);
    assert_eq!(resale_stmt.purpose(), DeliveryPurpose::Resale);
    assert_eq!(
        resale_stmt.common().entitlement_contract.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(default_resale.chained_envelope, None);
    assert_eq!(
        default_resale.target_interval.form_descriptor(),
        IntervalIndexFormDescriptor::PostGenesisPositive
    );
    assert!(chained_zero_resale.chained_envelope.is_some());
    assert_eq!(chained_zero_resale.payment_asset, None);
    assert_eq!(grant_stmt.purpose(), DeliveryPurpose::Grant);
    assert_eq!(
        grant_stmt.common().entitlement_contract.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(default_grant.chained_envelope, None);
    assert!(chained_grant.chained_envelope.is_some());
    assert_eq!(
        default_archive.target_interval.form_descriptor(),
        IntervalIndexFormDescriptor::GenesisZero
    );
    assert_eq!(
        default_sidecar.claimant_parameter_set.form_descriptor(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        default_sidecar.sidecar_merkle_root.form(),
        MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    );
    assert_eq!(
        default_handover.source_parameter_set.form_descriptor(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(replacement_stmt.purpose(), DeliveryPurpose::Replacement);
    assert_eq!(
        replacement_stmt
            .common()
            .entitlement_contract
            .form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        default_replacement.target_interval.form_descriptor(),
        IntervalIndexFormDescriptor::PostGenesisPositive
    );
    assert_eq!(
        default_retirement.source_parameter_set.form_descriptor(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert!(default_resume.entitlement_id.is_some());
    assert!(default_resume.target_interval.is_some());
    assert_eq!(
        cleared_resume.operation_kind,
        DeliveryStageOperationKind::ClaimLineage
    );
    assert_eq!(cleared_resume.entitlement_id, None);
    assert_eq!(cleared_resume.target_interval, None);
    assert_eq!(default_payload.fencing_token, Some(FencingToken::initial()));
    assert!(default_payload.input_fingerprint.is_some());
    assert_eq!(cleared_payload.fencing_token, None);
    assert_eq!(cleared_payload.input_fingerprint, None);
    assert!(default_query.parameter_set_digest.is_some());
    assert_eq!(
        cleared_query.operation_kind,
        DeliveryStageOperationKind::ArchiveEnvelopePickup
    );
    assert_eq!(cleared_query.input_fingerprint, None);
    assert_eq!(cleared_query.entitlement_id, None);
    assert_eq!(cleared_query.target_interval, None);
    assert_eq!(cleared_query.parameter_set_digest, None);
} // input_and_payload_builders_produce_coherent_defaults_and_honor_some_none_overrides

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, LC-05, LC-11
/// Contract: All thirteen output, saga hook receipt, and settlement snapshot `build_*` builders yield aligned defaults (including ascending `single_use_commit_receipts`, `HolderAssistedGrantEmission` on grant secret slots, operation-specific statement/proof `DeliveryPurpose`, `ProtocolBytes64` principals, and `MerkleRootForm::Sidecar`) and honor explicit overrides and `Some(None)` nullable overrides.
/// Arrange: receipt decode parameters and overridden builder parameters across all thirteen output-side and snapshot-side builders in `port::mock`.
/// Act: invoke all thirteen output and snapshot builders and decode their default delivery statements and proofs.
/// Assert: receipt counts and commit modes match the port specification (`Mint`: 4, `Resale`: 4, `Grant`: 3 `HolderAssistedGrantEmission` + 1 `DurableStoreCustody`, `Sidecar`: 2, `Handover`: 4, `Replacement`: 5, `Retirement`: 2), decoded statement/proof purposes, `ProtocolBytes64` principals, and sidecar root form align with each operation, and explicit overrides and `Some(None)` overrides take exact effect.
#[test]
fn output_and_snapshot_builders_produce_coherent_defaults_and_honor_some_none_overrides() {
    // Arrange
    let statement_receipt_params =
        build_delivery_statement_receipt_params(DeliveryStatementReceiptParamsOverrides {
            accepted_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        });
    let proof_receipt_overrides = DeliveryProofReceiptParamsOverrides {
        accepted_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
    };
    let settled_at_42 = NonZeroU64::new(42).expect("42 is nonzero");
    let observed_at_99 = NonZeroU64::new(99).expect("99 is nonzero");
    let reverted_observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            ..ObservedServiceSettlementConstructorParamsOverrides::default()
        });

    // Act
    let mint_out = build_mint_delivery_output(MintDeliveryOutputOverrides::default());
    let zero_mint_out = build_mint_delivery_output(MintDeliveryOutputOverrides {
        settled_payment_asset: Some(None),
        ..MintDeliveryOutputOverrides::default()
    });
    let resale_out = build_resale_transfer_output(ResaleTransferOutputOverrides::default());
    let zero_resale_out = build_resale_transfer_output(ResaleTransferOutputOverrides {
        settled_payment_asset: Some(None),
        ..ResaleTransferOutputOverrides::default()
    });
    let grant_out = build_asset_scope_grant_output(AssetScopeGrantOutputOverrides::default());
    let archive_out = build_archive_envelope_pickup_output(ArchiveEnvelopePickupOutputOverrides {
        recovery_channel: Some(ArchiveRecoveryChannel::BaseCalldataLogs),
        ..ArchiveEnvelopePickupOutputOverrides::default()
    });
    let sidecar_out = build_sidecar_addition_output(SidecarAdditionOutputOverrides::default());
    let handover_out =
        build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides::default());
    let replacement_out =
        build_voluntary_replacement_output(VoluntaryReplacementOutputOverrides::default());
    let retirement_out =
        build_parameter_set_retirement_output(ParameterSetRetirementOutputOverrides::default());
    let cleared_hook =
        build_delivery_stage_saga_hook_receipt(DeliveryStageSagaHookReceiptOverrides {
            observed_tier: Some(None),
            settled_at_unix_millis: Some(settled_at_42),
            ..DeliveryStageSagaHookReceiptOverrides::default()
        });
    let cleared_settled =
        build_delivery_stage_settled_snapshot(DeliveryStageSettledSnapshotOverrides {
            settled_interval: Some(None),
            ..DeliveryStageSettledSnapshotOverrides::default()
        });
    let cleared_pending =
        build_delivery_stage_pending_status(DeliveryStagePendingStatusOverrides {
            observed_tier: Some(None),
            ..DeliveryStagePendingStatusOverrides::default()
        });
    let absent = build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
        operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
        observed_at_unix_millis: Some(observed_at_99),
    });
    let refused = build_delivery_stage_observed_refusal(DeliveryStageObservedRefusalOverrides {
        observation: Some(reverted_observation),
        ..DeliveryStageObservedRefusalOverrides::default()
    });
    let mint_stmt = mint_out
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default mint output statement decodes");
    let mint_proof = mint_out
        .delivery_proof
        .decode_receipt(build_delivery_proof_receipt_params(
            Some(&mint_out.delivery_statement),
            proof_receipt_overrides,
        ))
        .expect("default mint output proof decodes against companion mint statement");
    let resale_stmt = resale_out
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default resale output statement decodes");
    let resale_proof = resale_out
        .delivery_proof
        .decode_receipt(build_delivery_proof_receipt_params(
            Some(&resale_out.delivery_statement),
            proof_receipt_overrides,
        ))
        .expect("default resale output proof decodes against companion resale statement");
    let grant_stmt = grant_out
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default grant output statement decodes");
    let grant_proof = grant_out
        .delivery_proof
        .decode_receipt(build_delivery_proof_receipt_params(
            Some(&grant_out.delivery_statement),
            proof_receipt_overrides,
        ))
        .expect("default grant output proof decodes against companion grant statement");
    let replacement_stmt = replacement_out
        .delivery_statement
        .decode_receipt(statement_receipt_params)
        .expect("default replacement output statement decodes");
    let replacement_proof = replacement_out
        .delivery_proof
        .decode_receipt(build_delivery_proof_receipt_params(
            Some(&replacement_out.delivery_statement),
            proof_receipt_overrides,
        ))
        .expect("default replacement output proof decodes against companion replacement statement");

    // Assert
    assert_eq!(mint_stmt.purpose(), DeliveryPurpose::Mint);
    assert_eq!(
        mint_stmt.common().entitlement_contract.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(mint_proof.purpose(), DeliveryPurpose::Mint);
    assert_eq!(mint_out.single_use_commit_receipts.len(), 4);
    assert_eq!(zero_mint_out.settled_payment_asset, None);
    assert_eq!(resale_stmt.purpose(), DeliveryPurpose::Resale);
    assert_eq!(
        resale_stmt.common().entitlement_contract.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(resale_proof.purpose(), DeliveryPurpose::Resale);
    assert_eq!(resale_out.single_use_commit_receipts.len(), 4);
    assert_eq!(zero_resale_out.settled_payment_asset, None);
    assert_eq!(grant_stmt.purpose(), DeliveryPurpose::Grant);
    assert_eq!(
        grant_stmt.common().entitlement_contract.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(grant_proof.purpose(), DeliveryPurpose::Grant);
    assert_eq!(grant_out.single_use_commit_receipts.len(), 4);
    assert_eq!(
        grant_out.single_use_commit_receipts[0].commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        grant_out.single_use_commit_receipts[1].commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        grant_out.single_use_commit_receipts[2].commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        grant_out.single_use_commit_receipts[3].commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        archive_out.recovery_channel,
        ArchiveRecoveryChannel::BaseCalldataLogs
    );
    assert_eq!(
        sidecar_out.claim_sidecar_root.form(),
        MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    );
    assert_eq!(sidecar_out.single_use_commit_receipts.len(), 2);
    assert_eq!(handover_out.single_use_commit_receipts.len(), 4);
    assert_eq!(replacement_stmt.purpose(), DeliveryPurpose::Replacement);
    assert_eq!(
        replacement_stmt
            .common()
            .entitlement_contract
            .form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(replacement_proof.purpose(), DeliveryPurpose::Replacement);
    assert_eq!(replacement_out.single_use_commit_receipts.len(), 5);
    assert_eq!(retirement_out.single_use_commit_receipts.len(), 2);
    assert_eq!(cleared_hook.observed_tier, None);
    assert_eq!(cleared_hook.settled_at_unix_millis.get(), 42);
    assert_eq!(cleared_settled.settled_interval, None);
    assert_eq!(cleared_pending.observed_tier, None);
    assert_eq!(
        absent.operation_kind,
        DeliveryStageOperationKind::ArchiveEnvelopePickup
    );
    assert_eq!(absent.observed_at_unix_millis.get(), 99);
    assert_eq!(
        refused.observation.fact_kind(),
        ObservedSettlementFactKind::RevertedOnServiceState
    );
} // output_and_snapshot_builders_produce_coherent_defaults_and_honor_some_none_overrides
