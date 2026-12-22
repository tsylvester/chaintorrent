//! `#[cfg(any(test, feature = "test-support"))]` product receipt-decoder, commit-receipt, outcome-envelope, saga-hook, and diagnostic-hygiene verification for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeEnvelope,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryProofReceiptParams,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementReceiptParams,
};
use protocol_products::deployment_identity::{
    IntervalIndex, IntervalIndexFormDescriptor, IntervalIndexReceiptParams, PaymentAssetId,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
};

use crate::acceptance::{DeliveryStageOutputForms, DeliveryStageOutputSlotForm};
use crate::declaration::{DeliveryStageFormDescriptor, DeliveryStageOutputSlot};
use crate::port::DeliveryStageOutput;

use super::contract_output_claim::verify_claim_lineage_output;
use super::interface_contract::DeliveryStageOutputDefect;

#[derive(Clone, Copy)]
pub(super) enum ExpectedReceiptSlot {
    Secret {
        scope: SingleUseScope,
        material_kind: SecretMaterialKind,
        commit_mode: SingleUseCommitMode,
    },
    Public {
        material_kind: PublicSingleUseMaterialKind,
        allow_output_emission: bool,
    },
}

pub(super) fn check_commit_receipts(
    actual: &[SingleUseCommitReceipt],
    expected: &[ExpectedReceiptSlot],
) -> Result<(), DeliveryStageOutputDefect> {
    if actual.len() != expected.len() {
        return Err(DeliveryStageOutputDefect::CommitReceiptsMismatch);
    }
    for (receipt, spec) in actual.iter().zip(expected.iter()) {
        if receipt.form_descriptor.declared_byte_length() == 0 {
            return Err(DeliveryStageOutputDefect::CommitReceiptsMismatch);
        }
        match *spec {
            ExpectedReceiptSlot::Secret {
                scope,
                material_kind,
                commit_mode,
            } => {
                if receipt.form_descriptor.scope() != scope
                    || receipt.form_descriptor.material_kind() != Some(material_kind)
                    || receipt.commit_mode != commit_mode
                {
                    return Err(DeliveryStageOutputDefect::CommitReceiptsMismatch);
                }
            }
            ExpectedReceiptSlot::Public {
                material_kind,
                allow_output_emission,
            } => {
                let is_expected_public = matches!(
                    receipt.form_descriptor,
                    SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: actual_kind,
                        ..
                    } if actual_kind == material_kind
                );
                let mode_ok = match receipt.commit_mode {
                    SingleUseCommitMode::DurableStoreCustody => true,
                    SingleUseCommitMode::OutputEmission => allow_output_emission,
                    SingleUseCommitMode::HolderAssistedGrantEmission => false,
                };
                if !is_expected_public || !mode_ok {
                    return Err(DeliveryStageOutputDefect::CommitReceiptsMismatch);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn check_outcome_envelope(
    envelope: &SettlementOutcomeEnvelope,
    expected_version: SettlementOutcomeRecordVersion,
    requires_encrypted_claim_once: bool,
) -> Result<(), DeliveryStageOutputDefect> {
    if envelope.record_version() != expected_version {
        return Err(DeliveryStageOutputDefect::OutcomeEnvelopeNonConformant);
    }
    match envelope.payload() {
        SettlementOutcomePayload::OutputProducts { slots } if !slots.is_empty() => {
            let has_claim_once = slots.iter().any(|slot| {
                slot.custody_mode() == OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
            });
            if has_claim_once != requires_encrypted_claim_once {
                return Err(DeliveryStageOutputDefect::OutcomeEnvelopeNonConformant);
            }
            Ok(())
        }
        SettlementOutcomePayload::OutputProducts { .. }
        | SettlementOutcomePayload::ObservedSettlement(_) => {
            Err(DeliveryStageOutputDefect::OutcomeEnvelopeNonConformant)
        }
    }
}

pub(super) struct DeliveryBundleCheck<'a> {
    pub(super) envelope: &'a EnvelopeProduct,
    pub(super) expected_envelope_form: EnvelopeProductFormDescriptor,
    pub(super) statement: &'a DeliveryStatementProduct,
    pub(super) expected_statement_form: DeliveryStatementFormDescriptor,
    pub(super) proof: &'a DeliveryProofProduct,
    pub(super) expected_proof_form: DeliveryProofFormDescriptor,
    pub(super) interval: &'a IntervalIndex,
    pub(super) expected_interval_form: IntervalIndexFormDescriptor,
    pub(super) pq_anchor: &'a PqKeyCommitment,
}

pub(super) fn check_verified_delivery_bundle(
    bundle: DeliveryBundleCheck<'_>,
) -> Result<(), DeliveryStageOutputDefect> {
    bundle
        .envelope
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: bundle.expected_envelope_form,
        })
        .map_err(|_| DeliveryStageOutputDefect::EnvelopeReceiptInvalid)?;
    bundle
        .statement
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: bundle.expected_statement_form,
        })
        .map_err(|_| DeliveryStageOutputDefect::StatementReceiptInvalid)?;
    bundle
        .proof
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: bundle.expected_proof_form,
            expected_statement: Some(bundle.statement),
        })
        .map_err(|_| DeliveryStageOutputDefect::ProofReceiptInvalid)?;
    bundle
        .interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: bundle.expected_interval_form,
        })
        .map_err(|_| DeliveryStageOutputDefect::IntervalReceiptInvalid)?;
    bundle
        .pq_anchor
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .map_err(|_| DeliveryStageOutputDefect::PqAnchorReceiptInvalid)?;
    Ok(())
}

fn check_optional_payment_asset(
    actual: Option<&PaymentAssetId>,
    is_priced: bool,
    exact_expected_form: Option<PaymentAssetIdFormDescriptor>,
) -> Result<(), DeliveryStageOutputDefect> {
    if !is_priced {
        return match actual {
            None => Ok(()),
            Some(_) => Err(DeliveryStageOutputDefect::PaymentAssetMismatch),
        };
    }
    let Some(payment_asset) = actual else {
        return Err(DeliveryStageOutputDefect::PaymentAssetMismatch);
    };
    let expected_form = match exact_expected_form {
        Some(form) => form,
        None => {
            let form = payment_asset.form_descriptor();
            if form.asset_kind().is_none() {
                return Err(DeliveryStageOutputDefect::PaymentAssetMismatch);
            }
            form
        }
    };
    payment_asset
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(|_| DeliveryStageOutputDefect::PaymentAssetMismatch)?;
    Ok(())
}

pub(super) struct OutputVerificationContext<'a> {
    pub(super) selected_form: DeliveryStageFormDescriptor,
    pub(super) expected_record_version: SettlementOutcomeRecordVersion,
    pub(super) resume_scope: Option<ExecutionIdempotencyScopeKind>,
    pub(super) admitted_output_forms: Option<&'a DeliveryStageOutputForms>,
}

pub(super) fn verify_delivery_output(
    ctx: OutputVerificationContext<'_>,
    output: &DeliveryStageOutput,
) -> Result<(), DeliveryStageOutputDefect> {
    if let Some(ExecutionIdempotencyScopeKind::SagaFinalizer) = ctx.resume_scope {
        let DeliveryStageOutput::Finalized(receipt) = output else {
            return Err(DeliveryStageOutputDefect::OutputArmMismatch);
        };
        if receipt.operation_kind != ctx.selected_form.operation_kind() {
            return Err(DeliveryStageOutputDefect::SagaHookReceiptMismatch);
        }
        return check_outcome_envelope(
            &receipt.outcome_envelope,
            ctx.expected_record_version,
            false,
        );
    }
    if let Some(ExecutionIdempotencyScopeKind::SagaCompensation) = ctx.resume_scope {
        let DeliveryStageOutput::Compensated(receipt) = output else {
            return Err(DeliveryStageOutputDefect::OutputArmMismatch);
        };
        if receipt.operation_kind != ctx.selected_form.operation_kind() {
            return Err(DeliveryStageOutputDefect::SagaHookReceiptMismatch);
        }
        return check_outcome_envelope(
            &receipt.outcome_envelope,
            ctx.expected_record_version,
            false,
        );
    }

    match ctx.selected_form {
        DeliveryStageFormDescriptor::Mint(mint_form) => {
            let DeliveryStageOutput::Mint(out) = output else {
                return Err(DeliveryStageOutputDefect::OutputArmMismatch);
            };
            check_verified_delivery_bundle(DeliveryBundleCheck {
                envelope: &out.delivered_envelope,
                expected_envelope_form: mint_form.envelope_form(),
                statement: &out.delivery_statement,
                expected_statement_form: mint_form.statement_form(),
                proof: &out.delivery_proof,
                expected_proof_form: mint_form.proof_form(),
                interval: &out.settled_interval,
                expected_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                pq_anchor: &out.recipient_pq_anchor,
            })?;
            let exact_payment = ctx.admitted_output_forms.and_then(|forms| {
                match forms
                    .output_slots
                    .get(&DeliveryStageOutputSlot::SettledPaymentAsset)
                {
                    Some(DeliveryStageOutputSlotForm::SettledPaymentAsset(form)) => Some(*form),
                    Some(
                        DeliveryStageOutputSlotForm::DeliveredEnvelope(_)
                        | DeliveryStageOutputSlotForm::DeliveryStatement(_)
                        | DeliveryStageOutputSlotForm::DeliveryProof(_)
                        | DeliveryStageOutputSlotForm::SettledInterval(_)
                        | DeliveryStageOutputSlotForm::ClaimSidecarRoot(_)
                        | DeliveryStageOutputSlotForm::HandedOverIssuanceSecret { .. }
                        | DeliveryStageOutputSlotForm::RetiredParameterSet(_),
                    )
                    | None => None,
                }
            });
            check_optional_payment_asset(
                out.settled_payment_asset.as_ref(),
                mint_form.is_priced(),
                exact_payment,
            )?;
            if !out
                .observed_tier
                .satisfies_minimum(mint_form.minimum_settlement_tier())
            {
                return Err(DeliveryStageOutputDefect::SettlementTierBelowMinimum);
            }
            let scope = mint_form.identity_scope().to_single_use_scope();
            check_commit_receipts(
                &out.single_use_commit_receipts,
                &[
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::IssuanceSecret,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        allow_output_emission: false,
                    },
                ],
            )?;
            check_outcome_envelope(&out.outcome_envelope, ctx.expected_record_version, false)
        }
        DeliveryStageFormDescriptor::ResaleTransfer(resale_form) => {
            let DeliveryStageOutput::ResaleTransfer(out) = output else {
                return Err(DeliveryStageOutputDefect::OutputArmMismatch);
            };
            check_verified_delivery_bundle(DeliveryBundleCheck {
                envelope: &out.delivered_envelope,
                expected_envelope_form: resale_form.envelope_form(),
                statement: &out.delivery_statement,
                expected_statement_form: resale_form.statement_form(),
                proof: &out.delivery_proof,
                expected_proof_form: resale_form.proof_form(),
                interval: &out.settled_interval,
                expected_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                pq_anchor: &out.recipient_pq_anchor,
            })?;
            check_optional_payment_asset(
                out.settled_payment_asset.as_ref(),
                resale_form.is_priced(),
                Some(resale_form.payment_asset_form()),
            )?;
            if !out
                .observed_tier
                .satisfies_minimum(resale_form.minimum_settlement_tier())
            {
                return Err(DeliveryStageOutputDefect::SettlementTierBelowMinimum);
            }
            let scope = resale_form.identity_scope().to_single_use_scope();
            check_commit_receipts(
                &out.single_use_commit_receipts,
                &[
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::DecryptedCredential,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        allow_output_emission: false,
                    },
                ],
            )?;
            check_outcome_envelope(&out.outcome_envelope, ctx.expected_record_version, false)
        }
        DeliveryStageFormDescriptor::AssetScopeGrant(grant_form) => {
            let DeliveryStageOutput::AssetScopeGrant(out) = output else {
                return Err(DeliveryStageOutputDefect::OutputArmMismatch);
            };
            check_verified_delivery_bundle(DeliveryBundleCheck {
                envelope: &out.delivered_envelope,
                expected_envelope_form: grant_form.envelope_form(),
                statement: &out.delivery_statement,
                expected_statement_form: grant_form.statement_form(),
                proof: &out.delivery_proof,
                expected_proof_form: grant_form.proof_form(),
                interval: &out.settled_interval,
                expected_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                pq_anchor: &out.recipient_pq_anchor,
            })?;
            if !out
                .observed_tier
                .satisfies_minimum(grant_form.minimum_settlement_tier())
            {
                return Err(DeliveryStageOutputDefect::SettlementTierBelowMinimum);
            }
            check_commit_receipts(
                &out.single_use_commit_receipts,
                &[
                    ExpectedReceiptSlot::Secret {
                        scope: SingleUseScope::AssetScope,
                        material_kind: SecretMaterialKind::DecryptedCredential,
                        commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope: SingleUseScope::AssetScope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope: SingleUseScope::AssetScope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        allow_output_emission: true,
                    },
                ],
            )?;
            check_outcome_envelope(&out.outcome_envelope, ctx.expected_record_version, false)
        }
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive_form) => {
            let DeliveryStageOutput::ArchiveEnvelopePickup(out) = output else {
                return Err(DeliveryStageOutputDefect::OutputArmMismatch);
            };
            out.delivered_envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: archive_form.envelope_form(),
                })
                .map_err(|_| DeliveryStageOutputDefect::EnvelopeReceiptInvalid)?;
            out.settled_interval
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: archive_form.interval_form(),
                })
                .map_err(|_| DeliveryStageOutputDefect::IntervalReceiptInvalid)?;
            if out.recovery_channel != archive_form.recovery_channel() {
                return Err(DeliveryStageOutputDefect::ArchiveChannelMismatch);
            }
            if !out
                .observed_tier
                .satisfies_minimum(archive_form.minimum_settlement_tier())
            {
                return Err(DeliveryStageOutputDefect::SettlementTierBelowMinimum);
            }
            check_outcome_envelope(&out.outcome_envelope, ctx.expected_record_version, false)
        }
        DeliveryStageFormDescriptor::ClaimLineage(claim_form) => {
            let DeliveryStageOutput::ClaimLineage(claim_out) = output else {
                return Err(DeliveryStageOutputDefect::OutputArmMismatch);
            };
            verify_claim_lineage_output(
                claim_form,
                ctx.expected_record_version,
                ctx.admitted_output_forms,
                output,
                claim_out.as_ref(),
            )
        }
    }
}
