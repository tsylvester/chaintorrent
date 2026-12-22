//! Private admitted [`DeliveryStageOutputForms`] builder for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    ClaimLineageMode, DeliveryStageFinalityDeclaration, DeliveryStageFormDescriptor,
    DeliveryStageInputSlot, DeliveryStageMemberDeclaration, DeliveryStageOutputSlot,
};

use super::interface::{
    DeliveryStageInputForms, DeliveryStageInputSlotForm, DeliveryStageOutputForms,
    DeliveryStageOutputSlotForm, DeliveryStagePlanParams,
};

pub(super) fn build_output_forms(
    declaration: &DeliveryStageMemberDeclaration,
    params: &DeliveryStagePlanParams,
    input_forms: &DeliveryStageInputForms,
    declared_finality: DeliveryStageFinalityDeclaration,
) -> DeliveryStageOutputForms {
    let selected_form = params.selected_form;
    let operation_kind = selected_form.operation_kind();
    let chain_forms = selected_form.chain_forms();
    let mut output_slots = BTreeMap::new();
    let (pq_anchor_form, single_use_commit_mode) = match selected_form {
        DeliveryStageFormDescriptor::Mint(mint_form) => {
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlotForm::DeliveredEnvelope(mint_form.envelope_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlotForm::DeliveryStatement(mint_form.statement_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlotForm::DeliveryProof(mint_form.proof_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::SettledInterval,
                DeliveryStageOutputSlotForm::SettledInterval(
                    IntervalIndexFormDescriptor::GenesisZero,
                ),
            );
            if mint_form.is_priced()
                && let Some(&DeliveryStageInputSlotForm::PaymentAsset(payment_asset_form)) =
                    input_forms.slots.get(&DeliveryStageInputSlot::PaymentAsset)
            {
                output_slots.insert(
                    DeliveryStageOutputSlot::SettledPaymentAsset,
                    DeliveryStageOutputSlotForm::SettledPaymentAsset(payment_asset_form),
                );
            }
            (
                Some(mint_form.pq_anchor_form()),
                Some(mint_form.single_use_commit_mode()),
            )
        }
        DeliveryStageFormDescriptor::ResaleTransfer(resale_form) => {
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlotForm::DeliveredEnvelope(resale_form.envelope_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlotForm::DeliveryStatement(resale_form.statement_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlotForm::DeliveryProof(resale_form.proof_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::SettledInterval,
                DeliveryStageOutputSlotForm::SettledInterval(
                    IntervalIndexFormDescriptor::PostGenesisPositive,
                ),
            );
            if resale_form.is_priced() {
                output_slots.insert(
                    DeliveryStageOutputSlot::SettledPaymentAsset,
                    DeliveryStageOutputSlotForm::SettledPaymentAsset(
                        resale_form.payment_asset_form(),
                    ),
                );
            }
            (
                Some(resale_form.pq_anchor_form()),
                Some(resale_form.single_use_commit_mode()),
            )
        }
        DeliveryStageFormDescriptor::AssetScopeGrant(grant_form) => {
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlotForm::DeliveredEnvelope(grant_form.envelope_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlotForm::DeliveryStatement(grant_form.statement_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlotForm::DeliveryProof(grant_form.proof_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::SettledInterval,
                DeliveryStageOutputSlotForm::SettledInterval(
                    IntervalIndexFormDescriptor::GenesisZero,
                ),
            );
            (
                Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                Some(grant_form.single_use_commit_mode()),
            )
        }
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive_form) => {
            output_slots.insert(
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlotForm::DeliveredEnvelope(archive_form.envelope_form()),
            );
            output_slots.insert(
                DeliveryStageOutputSlot::SettledInterval,
                DeliveryStageOutputSlotForm::SettledInterval(archive_form.interval_form()),
            );
            (None, None)
        }
        DeliveryStageFormDescriptor::ClaimLineage(claim_form) => match claim_form.lineage_mode() {
            ClaimLineageMode::SidecarAddition => {
                if let Some(&DeliveryStageInputSlotForm::SidecarMerkleRoot(merkle_root_form)) =
                    input_forms
                        .slots
                        .get(&DeliveryStageInputSlot::SidecarMerkleRoot)
                {
                    output_slots.insert(
                        DeliveryStageOutputSlot::ClaimSidecarRoot,
                        DeliveryStageOutputSlotForm::ClaimSidecarRoot(merkle_root_form),
                    );
                }
                (None, Some(SingleUseCommitMode::DurableStoreCustody))
            }
            ClaimLineageMode::IssuanceSecretHandover => {
                let source_cred = claim_form.source_parameter_set_form().credential_form();
                output_slots.insert(
                    DeliveryStageOutputSlot::HandedOverIssuanceSecret,
                    DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
                        form: IssuanceSecretFormDescriptor::from_credential_form(source_cred),
                        single_use_scope: SingleUseScope::AssetScope,
                    },
                );
                (None, Some(SingleUseCommitMode::DurableStoreCustody))
            }
            ClaimLineageMode::VoluntaryReplacement => {
                if let Some(stmt) = claim_form.replacement_statement_form() {
                    output_slots.insert(
                        DeliveryStageOutputSlot::DeliveredEnvelope,
                        DeliveryStageOutputSlotForm::DeliveredEnvelope(stmt.envelope_form()),
                    );
                    output_slots.insert(
                        DeliveryStageOutputSlot::DeliveryStatement,
                        DeliveryStageOutputSlotForm::DeliveryStatement(stmt),
                    );
                    output_slots.insert(
                        DeliveryStageOutputSlot::DeliveryProof,
                        DeliveryStageOutputSlotForm::DeliveryProof(stmt.expected_proof_form()),
                    );
                    output_slots.insert(
                        DeliveryStageOutputSlot::SettledInterval,
                        DeliveryStageOutputSlotForm::SettledInterval(
                            IntervalIndexFormDescriptor::PostGenesisPositive,
                        ),
                    );
                }
                (
                    Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                    Some(SingleUseCommitMode::DurableStoreCustody),
                )
            }
            ClaimLineageMode::ParameterSetRetirement => {
                output_slots.insert(
                    DeliveryStageOutputSlot::RetiredParameterSet,
                    DeliveryStageOutputSlotForm::RetiredParameterSet(
                        claim_form.source_parameter_set_form(),
                    ),
                );
                (None, Some(SingleUseCommitMode::DurableStoreCustody))
            }
        },
    };
    let consumed_single_use_input_slots: BTreeSet<DeliveryStageInputSlot> = input_forms
        .slots
        .keys()
        .copied()
        .filter(|slot| slot.is_single_use())
        .collect();
    let output_custody_modes = output_slots
        .iter()
        .map(|(&slot, &slot_form)| (slot, slot_form.custody_mode()))
        .collect();
    let output_inheritances = declaration
        .output_inheritances()
        .iter()
        .copied()
        .filter(|inh| {
            input_forms.slots.contains_key(&inh.source_input_slot)
                && output_slots.contains_key(&inh.output_slot)
        })
        .collect();

    DeliveryStageOutputForms {
        member_id: declaration.member_id(),
        admitted_form: selected_form,
        compatibility_statement_form: params.compatibility_statement_form,
        release_form: params.release_form,
        operation_kind,
        finality: declared_finality,
        verified_verifier_form: selected_form.verifier_form(),
        principal_form: chain_forms.principal_form(),
        entitlement_form: chain_forms.entitlement_form(),
        pq_anchor_form,
        single_use_commit_mode,
        consumed_single_use_input_slots,
        output_slots,
        output_custody_modes,
        output_inheritances,
    }
}
