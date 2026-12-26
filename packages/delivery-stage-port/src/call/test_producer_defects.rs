//! Unit tests verifying detection of all 16 [`DeliveryStageOutputDefect`] variants by `run_delivery_stage_producer_contract` (`CD-01` to `CD-06`, `CD-08`).

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    build_issuance_secret_product, build_parameter_set_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofView,
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    Lnp22VeProofViewOverrides, build_delivery_proof_product, build_delivery_statement_product,
    build_lnp22_ve_proof_view,
};
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    SettlementTierIdentifier, build_interval_index, build_payment_asset_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    build_envelope_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    build_merkle_root_product,
};

use crate::declaration::{
    ArchiveRecoveryChannel, ClaimLineageFormOverrides, ClaimLineageMode,
    DeliveryStageFormDescriptor, DeliveryStageOperationKind, build_archive_envelope_pickup_form,
    build_claim_lineage_form, build_mint_delivery_form, build_resale_transfer_form,
};
use crate::port::{
    ArchiveEnvelopePickupOutputOverrides, ClaimLineageOutput, DeliveryStageOutput,
    DeliveryStageSagaHookReceiptOverrides, IssuanceSecretHandoverOutputOverrides,
    MintDeliveryOutputOverrides, ParameterSetRetirementOutputOverrides,
    SidecarAdditionOutputOverrides, build_archive_envelope_pickup_output,
    build_delivery_stage_saga_hook_receipt, build_issuance_secret_handover_output,
    build_mint_delivery_output, build_parameter_set_retirement_output,
    build_sidecar_addition_output,
};

use super::interface::{
    DeliveryStageContractError, DeliveryStageOutputDefect, DeliveryStageProducerCase,
    DeliveryStageProducerContractPayload,
};
use super::mock::{
    build_delivery_stage_contract_deps, build_delivery_stage_producer_contract_params,
};
use super::run_delivery_stage_producer_contract;
use super::test::{ScriptedDeliveryStagePort, deps_with_port, poll_to_ready};
use super::test_fixtures::{
    coherent_fresh_case, coherent_resume_case, full_member_declaration, handover_outcome_envelope,
    unchained_statement_for_purpose,
};

fn run_single_defect(
    declaration: &crate::declaration::DeliveryStageMemberDeclaration,
    case: DeliveryStageProducerCase,
    output: DeliveryStageOutput,
) -> DeliveryStageOutputDefect {
    let mut once = Some(output);
    let call_deps = deps_with_port(ScriptedDeliveryStagePort::new(move |_, _| {
        Ok(once.take().expect("one output"))
    }));
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let params = build_delivery_stage_producer_contract_params(declaration, Default::default());
    let err = poll_to_ready(run_delivery_stage_producer_contract(
        &contract_deps,
        params,
        DeliveryStageProducerContractPayload { cases: vec![case] },
    ))
    .expect_err("defective output must fail");
    let DeliveryStageContractError::ProducerOutputDefect {
        case_index: 0,
        defect,
    } = err
    else {
        panic!("expected ProducerOutputDefect, got {err:?}");
    };
    defect
}

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, BRANCH-PRODUCER-OUTPUT-DEFECT
/// Contract: run_delivery_stage_producer_contract detects all eight core delivery and settlement output defects via owning product decode_receipt checks and minimum settlement tier enforcement.
/// Arrange: defective Mint outputs triggering OutputArmMismatch, EnvelopeReceiptInvalid, StatementReceiptInvalid, ProofReceiptInvalid (relational mismatch), IntervalReceiptInvalid, PaymentAssetMismatch, SettlementTierBelowMinimum, and PqAnchorReceiptInvalid.
/// Act: invoke run_delivery_stage_producer_contract on each defective output.
/// Assert: each defective output resolves to ProducerOutputDefect carrying the exact expected DeliveryStageOutputDefect variant.
#[test]
fn producer_contract_detects_core_delivery_and_settlement_defects() {
    // Arrange
    let declaration = full_member_declaration(true);
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));

    // Act & Assert
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_output(Default::default()),
            )),
        ),
        DeliveryStageOutputDefect::OutputArmMismatch
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    delivered_envelope: Some(build_envelope_product(
                        EnvelopeProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
                            ),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::EnvelopeReceiptInvalid
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    delivery_statement: Some(build_delivery_statement_product(
                        DeliveryStatementConstructorParamsOverrides {
                            form_descriptor: Some(
                                DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
                            ),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::StatementReceiptInvalid
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    delivery_statement: Some(unchained_statement_for_purpose(
                        DeliveryPurpose::Mint,
                    )),
                    delivery_proof: Some(build_delivery_proof_product(
                        DeliveryProofConstructorParamsOverrides {
                            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                            view: Some(DeliveryProofView::Lnp22VeCat5RegimeB(
                                build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                                    purpose: Some(DeliveryPurpose::Resale),
                                    ..Default::default()
                                }),
                            )),
                        },
                    )),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::ProofReceiptInvalid
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    settled_interval: Some(build_interval_index(
                        IntervalIndexConstructorParamsOverrides {
                            form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::IntervalReceiptInvalid
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    settled_payment_asset: Some(Some(build_payment_asset_id(
                        PaymentAssetIdConstructorParamsOverrides {
                            form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
                            view: None,
                        },
                    ))),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::PaymentAssetMismatch
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Soft),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::SettlementTierBelowMinimum
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    recipient_pq_anchor: Some(build_pq_key_commitment(
                        PqKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                            ),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::PqAnchorReceiptInvalid
    );
} // producer_contract_detects_core_delivery_and_settlement_defects

/// Covers: CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-PRODUCER-OUTPUT-DEFECT
/// Contract: run_delivery_stage_producer_contract detects all eight commit-receipt, archive-channel, claim-lineage, outcome-envelope, saga-hook, and handover diagnostic-secret-leak defects.
/// Arrange: defective outputs covering CommitReceiptsMismatch, ArchiveChannelMismatch, SidecarRootReceiptInvalid, HandedOverSecretReceiptInvalid, RetiredParameterSetReceiptInvalid, OutcomeEnvelopeNonConformant, SagaHookReceiptMismatch, and DiagnosticSecretLeak.
/// Act: invoke run_delivery_stage_producer_contract on each defective output.
/// Assert: each defective output resolves to ProducerOutputDefect carrying the exact expected DeliveryStageOutputDefect variant.
#[test]
fn producer_contract_detects_commit_archive_lineage_saga_and_hygiene_defects() {
    // Arrange
    let declaration = full_member_declaration(true);
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let resale_form =
        DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(Default::default()));
    let archive_form = DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
        build_archive_envelope_pickup_form(Default::default()),
    );
    let sidecar_form = DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(
        ClaimLineageFormOverrides {
            lineage_mode: Some(ClaimLineageMode::SidecarAddition),
            replacement_statement_form: Some(None),
            ..Default::default()
        },
    ));
    let handover_form = DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(
        ClaimLineageFormOverrides {
            lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
            replacement_statement_form: Some(None),
            ..Default::default()
        },
    ));
    let retirement_form = DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(
        ClaimLineageFormOverrides {
            lineage_mode: Some(ClaimLineageMode::ParameterSetRetirement),
            replacement_statement_form: Some(None),
            ..Default::default()
        },
    ));

    // Act & Assert
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    single_use_commit_receipts: Some(vec![]),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::CommitReceiptsMismatch
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, archive_form),
            DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_output(ArchiveEnvelopePickupOutputOverrides {
                    settled_interval: Some(build_interval_index(
                        IntervalIndexConstructorParamsOverrides {
                            form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                            view: None,
                        },
                    )),
                    recovery_channel: Some(ArchiveRecoveryChannel::BaseCalldataLogs),
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    ..Default::default()
                }),
            )),
        ),
        DeliveryStageOutputDefect::ArchiveChannelMismatch
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, sidecar_form),
            DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::SidecarAddition(
                build_sidecar_addition_output(SidecarAdditionOutputOverrides {
                    claim_sidecar_root: Some(build_merkle_root_product(
                        MerkleRootProductConstructorParamsOverrides {
                            form: Some(MerkleRootForm::PlaintextPublic {
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                            view: None,
                        },
                    )),
                    ..Default::default()
                }),
            ))),
        ),
        DeliveryStageOutputDefect::SidecarRootReceiptInvalid
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, handover_form),
            DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::IssuanceSecretHandover(build_issuance_secret_handover_output(
                    IssuanceSecretHandoverOutputOverrides {
                        handed_over_issuance_secret: Some(build_issuance_secret_product(
                            IssuanceSecretProductConstructorParamsOverrides {
                                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat3Asset),
                                view: None,
                            },
                        )),
                        outcome_envelope: Some(handover_outcome_envelope()),
                        ..Default::default()
                    },
                )),
            )),
        ),
        DeliveryStageOutputDefect::HandedOverSecretReceiptInvalid
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, retirement_form),
            DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::ParameterSetRetirement(build_parameter_set_retirement_output(
                    ParameterSetRetirementOutputOverrides {
                        retired_parameter_set: Some(build_parameter_set_product(
                            ParameterSetProductConstructorParamsOverrides {
                                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
                                view: None,
                            },
                        )),
                        ..Default::default()
                    },
                )),
            )),
        ),
        DeliveryStageOutputDefect::RetiredParameterSetReceiptInvalid
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, mint_form),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                                build_observed_service_settlement(Default::default()),
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::OutcomeEnvelopeNonConformant
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, handover_form),
            DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::IssuanceSecretHandover(build_issuance_secret_handover_output(
                    Default::default(),
                )),
            )),
        ),
        DeliveryStageOutputDefect::OutcomeEnvelopeNonConformant
    );
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_resume_case(
                &declaration,
                resale_form,
                ExecutionIdempotencyScopeKind::SagaFinalizer,
            ),
            DeliveryStageOutput::Finalized(Box::new(build_delivery_stage_saga_hook_receipt(
                DeliveryStageSagaHookReceiptOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::Mint),
                    ..Default::default()
                },
            ))),
        ),
        DeliveryStageOutputDefect::SagaHookReceiptMismatch
    );

    let leaked_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: None,
        });
    let leaked_bytes = leaked_secret
        .expose_for_custody()
        .expect("IssuanceSecret is CustodyProtected")
        .to_vec();
    let leaky_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        encoded_bytes: Some(leaked_bytes),
                    },
                )],
            }),
            ..Default::default()
        });
    assert_eq!(
        run_single_defect(
            &declaration,
            coherent_fresh_case(&declaration, handover_form),
            DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::IssuanceSecretHandover(build_issuance_secret_handover_output(
                    IssuanceSecretHandoverOutputOverrides {
                        handed_over_issuance_secret: Some(leaked_secret),
                        outcome_envelope: Some(leaky_envelope),
                        ..Default::default()
                    },
                )),
            )),
        ),
        DeliveryStageOutputDefect::DiagnosticSecretLeak
    );
} // producer_contract_detects_commit_archive_lineage_saga_and_hygiene_defects
